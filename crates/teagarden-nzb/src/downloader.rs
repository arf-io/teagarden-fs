use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

/// Read/write timeout on the NNTP socket. A hung or slow server that accepts the
/// TCP connection but then trickles or withholds data cannot block the download
/// thread forever — the blocking read/write fails once this elapses with no I/O.
const NNTP_IO_TIMEOUT: Duration = Duration::from_secs(60);

use crate::config::NzbConfig;
use crate::error::NzbError;
use crate::parser::{NzbDocument, NzbFile};
use crate::yenc::decode_yenc_multi;

/// Downloads the files described by an [`NzbDocument`] over NNTP using an [`NzbConfig`].
pub struct NzbDownloader {
    config: NzbConfig,
}

/// Progress snapshot reported to the caller after each downloaded segment.
pub struct DownloadProgress {
    /// Total bytes expected across all segments of all files.
    pub total_bytes: u64,
    /// Bytes decoded and downloaded so far.
    pub downloaded_bytes: u64,
    /// Subject of the file currently being downloaded.
    pub current_file: String,
    /// Number of segments processed so far (including skipped/missing ones).
    pub segments_done: u32,
    /// Total number of segments across all files.
    pub segments_total: u32,
}

// ---------------------------------------------------------------------------
// Unified plain/TLS stream
// ---------------------------------------------------------------------------

/// A combined Read+Write handle for either a plain or TLS NNTP connection.
/// TLS uses rustls (pure Rust, no OpenSSL) so the binary links statically and
/// cross-compiles without a system TLS library.
enum NntpStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for NntpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for NntpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Build a rustls `ClientConnection` for `server`, trusting the Mozilla webpki
/// root store (bundled, no system cert dependency).
fn rustls_client_connection(server: &str) -> Result<rustls::ClientConnection, NzbError> {
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let server_name = rustls_pki_types::ServerName::try_from(server.to_string())
        .map_err(|e| NzbError::Nntp(format!("invalid TLS server name '{server}': {e}")))?;
    rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
        .map_err(|e| NzbError::Nntp(format!("rustls client init: {e}")))
}

impl NzbDownloader {
    /// Create a downloader bound to the given server connection settings.
    pub fn new(config: NzbConfig) -> Self {
        Self { config }
    }

    /// Check that the document is downloadable: it has at least one file, every
    /// file has at least one segment, and the configured connection count is valid.
    pub fn validate(&self, doc: &NzbDocument) -> Result<(), NzbError> {
        if doc.files.is_empty() {
            return Err(NzbError::InvalidNzb("NZB has no files".into()));
        }
        for file in &doc.files {
            if file.segments.is_empty() {
                return Err(NzbError::InvalidNzb(format!(
                    "file '{}' has no segments",
                    file.subject
                )));
            }
        }
        if self.config.connections < 1 {
            return Err(NzbError::InvalidNzb("connections must be >= 1".into()));
        }
        Ok(())
    }

    /// Build the list of `BODY <message-id>` NNTP commands that fetching this
    /// document would issue, in document order — a dry run of the download.
    pub fn plan(&self, doc: &NzbDocument) -> Vec<String> {
        doc.files
            .iter()
            .flat_map(|f| f.segments.iter())
            .map(|s| format!("BODY <{}>", s.message_id))
            .collect()
    }

    /// Connect to the NNTP server and download all files in the NZB document.
    ///
    /// Downloads each segment in segment-number order, yEnc-decodes it, reassembles
    /// multi-part files, and writes them to `config.output_dir`. Calls `progress` after
    /// each segment if provided. Returns the paths of all written files.
    pub fn execute(
        &self,
        doc: &NzbDocument,
        mut progress: Option<&mut dyn FnMut(DownloadProgress)>,
    ) -> Result<Vec<PathBuf>, NzbError> {
        self.validate(doc)?;

        let total_segments: u32 = doc.files.iter().map(|f| f.segments.len() as u32).sum();
        let total_bytes: u64 = doc
            .files
            .iter()
            .flat_map(|f| f.segments.iter())
            .map(|s| s.bytes)
            .sum();

        let addr = format!("{}:{}", self.config.server, self.config.port);
        let tcp = TcpStream::connect(&addr)
            .map_err(|e| NzbError::Nntp(format!("connect to {addr}: {e}")))?;
        // Bound every subsequent blocking read/write so a hung/slow server cannot
        // pin this thread forever. Set on the underlying TcpStream before the TLS
        // wrap so the timeout propagates through the TLS layer too.
        tcp.set_read_timeout(Some(NNTP_IO_TIMEOUT)).ok();
        tcp.set_write_timeout(Some(NNTP_IO_TIMEOUT)).ok();

        let nntp = if self.config.ssl {
            let conn = rustls_client_connection(&self.config.server)?;
            let tls = rustls::StreamOwned::new(conn, tcp);
            tracing::debug!(server = %self.config.server, "NNTP TLS (rustls) connection ready");
            NntpStream::Tls(Box::new(tls))
        } else {
            NntpStream::Plain(tcp)
        };

        let mut reader = BufReader::new(nntp);

        // Read welcome banner
        let banner = read_line(&mut reader)?;
        if !banner.starts_with("200") && !banner.starts_with("201") {
            return Err(NzbError::Nntp(format!("unexpected banner: {banner}")));
        }

        // Authenticate if credentials provided
        if let Some(user) = &self.config.username {
            nntp_cmd(&mut reader, &format!("AUTHINFO USER {user}"))?;
            if let Some(pass) = &self.config.password {
                nntp_cmd(&mut reader, &format!("AUTHINFO PASS {pass}"))?;
            }
        }

        let mut written_files: Vec<PathBuf> = Vec::new();
        let mut segments_done: u32 = 0;
        let mut downloaded_bytes: u64 = 0;

        for nzb_file in &doc.files {
            let file_data = self.download_file(
                nzb_file,
                &mut reader,
                &mut segments_done,
                &mut downloaded_bytes,
                total_bytes,
                total_segments,
                &mut progress,
            )?;

            if let Some((filename, data)) = file_data {
                let out_path = self.config.output_dir.join(&filename);
                std::fs::write(&out_path, &data)?;
                written_files.push(out_path);
            }
        }

        // QUIT gracefully
        let _ = reader.get_mut().write_all(b"QUIT\r\n");

        Ok(written_files)
    }

    #[allow(clippy::too_many_arguments)]
    fn download_file(
        &self,
        nzb_file: &NzbFile,
        reader: &mut BufReader<NntpStream>,
        segments_done: &mut u32,
        downloaded_bytes: &mut u64,
        total_bytes: u64,
        total_segments: u32,
        progress: &mut Option<&mut dyn FnMut(DownloadProgress)>,
    ) -> Result<Option<(String, Vec<u8>)>, NzbError> {
        let mut sorted_segments = nzb_file.segments.clone();
        sorted_segments.sort_by_key(|s| s.number);

        // Map: segment_number → decoded bytes
        let mut parts: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut filename = String::new();

        for seg in &sorted_segments {
            let cmd = format!("BODY <{}>\r\n", seg.message_id);
            reader
                .get_mut()
                .write_all(cmd.as_bytes())
                .map_err(|e| NzbError::Nntp(format!("write BODY: {e}")))?;

            let response = read_line(reader)?;
            if !response.starts_with("222") {
                // 430 = no such article. Writing the file without this segment
                // would silently produce a truncated or corrupt file, so refuse.
                return Err(NzbError::Nntp(format!(
                    "segment {} of '{}' is not available on the server: {response}",
                    seg.number, nzb_file.subject
                )));
            }

            // Read article body until ".\r\n"
            let raw = read_article_body(reader)?;
            let (decoded, meta) = decode_yenc_multi(&raw)?;

            if filename.is_empty() && !meta.name.is_empty() {
                filename = sanitize_path(&meta.name);
            }

            *downloaded_bytes += decoded.len() as u64;
            parts.insert(seg.number, decoded);

            *segments_done += 1;
            if let Some(ref mut cb) = progress {
                cb(DownloadProgress {
                    total_bytes,
                    downloaded_bytes: *downloaded_bytes,
                    current_file: nzb_file.subject.clone(),
                    segments_done: *segments_done,
                    segments_total: total_segments,
                });
            }
        }

        if parts.is_empty() {
            return Ok(None);
        }

        // Reassemble in segment order
        let mut assembled: Vec<u8> = Vec::new();
        let mut seg_nums: Vec<u32> = parts.keys().copied().collect();
        seg_nums.sort_unstable();
        for n in seg_nums {
            assembled.extend_from_slice(&parts[&n]);
        }

        if filename.is_empty() {
            filename = format!("file_{}.bin", sanitize(&nzb_file.subject));
        }

        Ok(Some((filename, assembled)))
    }
}

/// Maximum bytes in a single NNTP protocol/response/article line. Generous for any
/// real line; bounds memory against a hostile/buggy server that streams a
/// newline-less line forever (`BufRead::read_line` has NO internal cap, so without
/// this the line buffer would grow until the process OOMs — the per-read idle
/// timeout bounds time-since-last-byte, not total bytes).
const MAX_LINE_BYTES: usize = 64 * 1024;

/// Read one `\n`-terminated line, as raw bytes, bounded to `MAX_LINE_BYTES`. The
/// returned bytes keep their line ending (so callers can match `".\r\n"`); an EMPTY
/// vector means EOF. Errors if the cap is reached without a terminator (a no-newline
/// flood).
///
/// Article bodies are binary (yEnc output uses every byte value), so they must never
/// pass through a `String`: lossy UTF-8 conversion replaces every byte >= 0x80 with
/// U+FFFD and silently corrupts the downloaded file.
fn read_capped_line_bytes(reader: &mut BufReader<NntpStream>) -> Result<Vec<u8>, NzbError> {
    let mut buf: Vec<u8> = Vec::new();
    // take(MAX+1) so reading exactly MAX+1 bytes without a '\n' is detectable as
    // "over the cap" rather than a borderline-valid MAX-length line.
    let n = (&mut *reader)
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|e| NzbError::Nntp(format!("read: {e}")))?;
    if n > MAX_LINE_BYTES && buf.last() != Some(&b'\n') {
        return Err(NzbError::Nntp(format!(
            "NNTP line exceeds {MAX_LINE_BYTES} bytes without a terminator"
        )));
    }
    Ok(buf)
}

/// [`read_capped_line_bytes`] for protocol lines (status replies), which are text.
fn read_capped_line(reader: &mut BufReader<NntpStream>) -> Result<String, NzbError> {
    let buf = read_capped_line_bytes(reader)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_line(reader: &mut BufReader<NntpStream>) -> Result<String, NzbError> {
    let line = read_capped_line(reader)?;
    if line.is_empty() {
        return Err(NzbError::Nntp("connection closed by server".into()));
    }
    Ok(line.trim_end().to_string())
}

fn nntp_cmd(reader: &mut BufReader<NntpStream>, cmd: &str) -> Result<String, NzbError> {
    let msg = format!("{cmd}\r\n");
    reader
        .get_mut()
        .write_all(msg.as_bytes())
        .map_err(|e| NzbError::Nntp(format!("write {cmd}: {e}")))?;
    let resp = read_line(reader)?;
    let code: u16 = resp.get(..3).and_then(|s| s.parse().ok()).unwrap_or(0);
    if !(200..=399).contains(&code) {
        return Err(NzbError::Nntp(format!("NNTP error for `{cmd}`: {resp}")));
    }
    Ok(resp)
}

const MAX_BODY_BYTES: usize = 100 * 1024 * 1024; // 100 MiB per article

fn read_article_body(reader: &mut BufReader<NntpStream>) -> Result<Vec<u8>, NzbError> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        let line = read_capped_line_bytes(reader)?;
        // Empty == EOF before the terminating "." line: the server closed (or
        // half-closed) mid-article. Without this check the loop would spin forever at
        // 100% CPU — read kept returning EOF with an empty line that never matches the
        // terminator and never grows `body` (so even MAX_BODY_BYTES can't trip).
        if line.is_empty() {
            return Err(NzbError::Nntp(
                "connection closed before article terminator".into(),
            ));
        }
        if line == b".\r\n" || line == b".\n" {
            break;
        }
        // Dot-stuffing: leading ".." → "."
        let content = if line.starts_with(b"..") {
            &line[1..]
        } else {
            &line[..]
        };
        body.extend_from_slice(content);
        if body.len() > MAX_BODY_BYTES {
            return Err(NzbError::Nntp(format!(
                "article body exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
    }
    Ok(body)
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

/// Extract the bare filename from a yEnc `name=` field, stripping path components.
fn sanitize_path(s: &str) -> String {
    std::path::Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .map(sanitize)
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// Red-team: an NNTP server that sends a few article lines then closes WITHOUT
    /// the terminating "." line must make `read_article_body` return an error, not
    /// spin forever at 100% CPU. RED without the EOF guard: on a closed socket
    /// `read_line` returns `Ok(0)` with an empty line on every iteration, never
    /// matching the terminator and never growing `body`, so the loop never exits.
    #[test]
    fn read_article_body_errors_on_premature_eof_instead_of_cpu_spinning() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Server: write two body lines, then close (no ".\r\n" terminator).
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(b"first article line\r\nsecond line\r\n")
                .unwrap();
            // drop s -> half-close, the client sees EOF before the terminator
        });

        let client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut reader = BufReader::new(NntpStream::Plain(client));

        // Run on a worker thread and bound the wait, so a regression (spin) FAILS the
        // test within the deadline instead of hanging CI.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = read_article_body(&mut reader);
            let _ = tx.send(r);
        });

        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(result) => assert!(
                result.is_err(),
                "expected an error on premature EOF, got Ok"
            ),
            Err(_) => panic!("read_article_body did not return within 5s — it spun (CPU runaway)"),
        }
        server.join().unwrap();
    }

    /// Red-team: a server that streams a line longer than `MAX_LINE_BYTES` with no
    /// terminator must make the bounded line reader ERROR at the cap rather than grow
    /// the buffer unbounded (OOM). The unbounded `BufRead::read_line` returns the
    /// whole giant line on EOF; `read_capped_line` rejects it.
    #[test]
    fn read_capped_line_errors_on_overlong_line_without_terminator() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // MAX_LINE_BYTES + 1 bytes, no '\n', then close.
            let _ = s.write_all(&vec![b'A'; MAX_LINE_BYTES + 1]);
        });

        let client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut reader = BufReader::new(NntpStream::Plain(client));

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_capped_line(&mut reader));
        });
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(result) => assert!(
                result.is_err(),
                "an over-long line without a terminator must error at the cap, not return a giant line"
            ),
            Err(_) => panic!("read_capped_line did not return within 5s"),
        }
        server.join().unwrap();
    }

    /// Regression: an article body is binary. Every byte value, including all those
    /// from 0x80 up (not valid UTF-8 on their own), must arrive unchanged; a lossy
    /// `String` conversion turned each such byte into U+FFFD and corrupted every
    /// downloaded file.
    #[test]
    fn read_article_body_keeps_every_byte_value() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Every byte value except the line terminators, in two lines, then ".".
        let line: Vec<u8> = (0u8..=255).filter(|b| *b != b'\n' && *b != b'\r').collect();
        let mut wire = line.clone();
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(b"..dot-stuffed\r\n.\r\n");
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.write_all(&wire).unwrap();
        });
        let client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut reader = BufReader::new(NntpStream::Plain(client));
        let body = read_article_body(&mut reader).unwrap();
        let mut expected = line;
        expected.extend_from_slice(b"\r\n.dot-stuffed\r\n");
        assert_eq!(body, expected);
        server.join().unwrap();
    }
}
