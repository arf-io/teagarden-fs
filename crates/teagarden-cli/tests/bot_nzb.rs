//! `teagarden nzb download` and `teagarden bot start` through the shipped binary.
//!
//! Nothing here touches Telegram or the internet. The NZB download talks to a
//! throwaway NNTP server on 127.0.0.1 that this test starts; the bot tests cover
//! the argument and token handling that happens before the bot would connect
//! (its chat loop is covered in the `teagarden-bot` crate against a stand-in
//! Telegram Bot API client).
#![cfg(any(feature = "nzb", feature = "bot"))]

use assert_cmd::Command;
#[cfg(any(feature = "nzb", feature = "bot"))]
use predicates::prelude::*;
use tempfile::TempDir;

fn teagarden(home: &TempDir) -> Command {
    let mut c = Command::cargo_bin("teagarden").unwrap();
    c.env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env(
            "TEAGARDEN_CONFIG_DIR",
            home.path().join(".config/teagarden"),
        )
        .env_remove("TG_API_ID")
        .env_remove("TG_API_HASH")
        .env_remove("NZB_SERVER")
        .env_remove("NZB_USERNAME")
        .env_remove("NZB_PASSWORD")
        .env_remove("TEAGARDEN_BOT_TOKEN")
        .env_remove("TEAGARDEN_BOT_OWNER_ID");
    c
}

#[cfg(feature = "nzb")]
mod nzb {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    const NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head><meta type="title">Fixture</meta></head>
  <file poster="p@example.com" date="1" subject="fixture.bin (1/2)">
    <groups><group>alt.binaries.example</group></groups>
    <segments>
      <segment bytes="5" number="1">one@example.com</segment>
      <segment bytes="5" number="2">two@example.com</segment>
    </segments>
  </file>
</nzb>"#;

    /// yEnc-encode one part of `name`.
    fn yenc_part(
        name: &str,
        total: usize,
        part: usize,
        begin: usize,
        data: &[u8],
        crc: &str,
    ) -> Vec<u8> {
        let mut out = format!(
            "=ybegin part={part} line=128 size={total} name={name}\r\n=ypart begin={} end={}\r\n",
            begin + 1,
            begin + data.len()
        )
        .into_bytes();
        for &b in data {
            let enc = b.wrapping_add(42);
            if matches!(enc, 0 | b'\n' | b'\r' | b'=') {
                out.extend_from_slice(&[b'=', enc.wrapping_add(64)]);
            } else {
                out.push(enc);
            }
        }
        out.extend_from_slice(
            format!("\r\n=yend size={} part={part} pcrc32={crc}\r\n", data.len()).as_bytes(),
        );
        out
    }

    /// What the fixture server does for the second article.
    #[derive(Clone, Copy)]
    enum Second {
        Good,
        Missing,
        BadCrc,
    }

    /// A one-connection plain NNTP server that requires AUTHINFO and serves the two
    /// fixture articles. Returns its port and the thread, which yields the commands
    /// it received.
    fn serve(second: Second) -> (u16, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut seen = Vec::new();
            writer.write_all(b"200 fixture NNTP ready\r\n").unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let cmd = line.trim_end().to_string();
                seen.push(cmd.clone());
                if cmd.starts_with("AUTHINFO USER") {
                    writer.write_all(b"381 password required\r\n").unwrap();
                } else if cmd.starts_with("AUTHINFO PASS") {
                    writer.write_all(b"281 ok\r\n").unwrap();
                } else if cmd == "BODY <one@example.com>" {
                    writer.write_all(b"222 0 <one@example.com>\r\n").unwrap();
                    writer
                        .write_all(&yenc_part("fixture.bin", 10, 1, 0, b"hello", "3610a686"))
                        .unwrap();
                    writer.write_all(b".\r\n").unwrap();
                } else if cmd == "BODY <two@example.com>" {
                    if matches!(second, Second::Missing) {
                        writer.write_all(b"430 no such article\r\n").unwrap();
                        continue;
                    }
                    let crc = if matches!(second, Second::BadCrc) {
                        "00000000"
                    } else {
                        "3a771143"
                    };
                    writer.write_all(b"222 0 <two@example.com>\r\n").unwrap();
                    writer
                        .write_all(&yenc_part("fixture.bin", 10, 2, 5, b"world", crc))
                        .unwrap();
                    writer.write_all(b".\r\n").unwrap();
                } else if cmd == "QUIT" {
                    break;
                } else {
                    writer.write_all(b"500 unknown command\r\n").unwrap();
                }
            }
            seen
        });
        (port, handle)
    }

    #[test]
    fn dry_run_plans_the_download_without_connecting() {
        let home = TempDir::new().unwrap();
        let nzb = home.path().join("fixture.nzb");
        std::fs::write(&nzb, NZB).unwrap();
        // Port 1 on localhost: a connection would be refused, so a pass proves none was made.
        teagarden(&home)
            .args(["nzb", "download"])
            .arg(&nzb)
            .args([
                "--server",
                "127.0.0.1",
                "--port",
                "1",
                "--ssl",
                "false",
                "--dry-run",
            ])
            .assert()
            .success()
            .stdout(predicate::str::contains("NZB: Fixture"))
            .stdout(predicate::str::contains("BODY <one@example.com>"))
            .stdout(predicate::str::contains("BODY <two@example.com>"));
    }

    #[test]
    fn download_reassembles_the_file_from_a_real_nntp_exchange() {
        let home = TempDir::new().unwrap();
        let nzb = home.path().join("fixture.nzb");
        std::fs::write(&nzb, NZB).unwrap();
        let pw = home.path().join("nntp.pass");
        std::fs::write(&pw, "s3cret-fixture\n").unwrap();
        let out = home.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let (port, server) = serve(Second::Good);

        let assert = teagarden(&home)
            .args(["nzb", "download"])
            .arg(&nzb)
            .args(["--server", "127.0.0.1", "--ssl", "false", "--port"])
            .arg(port.to_string())
            .args(["--username", "reader", "--password-file"])
            .arg(&pw)
            .arg("--output-dir")
            .arg(&out)
            .assert()
            .success()
            .stdout(predicate::str::contains("Downloaded 1 file(s)"));
        // The password never reaches the output.
        assert.stdout(predicate::str::contains("s3cret-fixture").not());

        assert_eq!(
            std::fs::read(out.join("fixture.bin")).unwrap(),
            b"helloworld"
        );
        let seen = server.join().unwrap();
        assert_eq!(seen[0], "AUTHINFO USER reader");
        assert_eq!(seen[1], "AUTHINFO PASS s3cret-fixture");
        assert!(
            seen.contains(&"BODY <two@example.com>".to_string()),
            "{seen:?}"
        );
    }

    /// A missing article or a damaged one must fail the download and leave no file
    /// behind, instead of writing a truncated or corrupt one.
    #[test]
    fn a_missing_or_damaged_article_fails_the_download_and_writes_nothing() {
        for (second, message) in [
            (Second::Missing, "not available on the server"),
            (Second::BadCrc, "CRC-32 mismatch"),
        ] {
            let home = TempDir::new().unwrap();
            let nzb = home.path().join("fixture.nzb");
            std::fs::write(&nzb, NZB).unwrap();
            let out = home.path().join("out");
            std::fs::create_dir(&out).unwrap();
            let (port, server) = serve(second);
            teagarden(&home)
                .args(["nzb", "download"])
                .arg(&nzb)
                .args(["--server", "127.0.0.1", "--ssl", "false", "--port"])
                .arg(port.to_string())
                .arg("--output-dir")
                .arg(&out)
                .assert()
                .failure()
                .stderr(predicate::str::contains(message));
            assert!(
                std::fs::read_dir(&out).unwrap().next().is_none(),
                "no partial file may be written"
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn download_refuses_an_unreadable_or_invalid_nzb() {
        let home = TempDir::new().unwrap();
        teagarden(&home)
            .args(["nzb", "download", "missing.nzb", "--server", "127.0.0.1"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot read"));
        let bad = home.path().join("bad.nzb");
        std::fs::write(&bad, "<nzb><file>").unwrap();
        teagarden(&home)
            .args(["nzb", "download"])
            .arg(&bad)
            .args(["--server", "127.0.0.1", "--dry-run"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("NZB has no files"));
    }

    #[test]
    fn password_and_password_file_conflict() {
        let home = TempDir::new().unwrap();
        teagarden(&home)
            .args([
                "nzb",
                "download",
                "x.nzb",
                "--server",
                "h",
                "--password",
                "a",
                "--password-file",
                "b",
            ])
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }
}

#[cfg(feature = "bot")]
mod bot {
    use super::*;

    #[test]
    fn help_says_what_the_bot_is_and_is_not() {
        let home = TempDir::new().unwrap();
        teagarden(&home)
            .args(["bot", "start", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("--token-file"))
            .stdout(predicate::str::contains("REST API"))
            .stdout(predicate::str::contains("owner"));
        teagarden(&home)
            .args(["bot", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("RBAC").or(predicate::str::contains("role")));
    }

    #[test]
    fn start_needs_a_token() {
        let home = TempDir::new().unwrap();
        teagarden(&home)
            .args(["bot", "start", "--owner-id", "1"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("a bot token is required"));
    }

    #[test]
    fn a_malformed_token_is_refused_without_echoing_it() {
        let home = TempDir::new().unwrap();
        let file = home.path().join("token");
        std::fs::write(&file, "not-a-token-but-sensitive-looking-text\n").unwrap();
        teagarden(&home)
            .args(["bot", "start", "--owner-id", "1", "--token-file"])
            .arg(&file)
            .assert()
            .failure()
            .stderr(predicate::str::contains("bot token"))
            .stderr(predicate::str::contains("sensitive-looking").not());
    }
}
