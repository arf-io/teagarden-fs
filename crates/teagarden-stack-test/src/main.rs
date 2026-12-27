//! Cross-stack integration test for teagarden.
//!
//! Exercises the full encrypt → Telegram-upload → Telegram-download → decrypt
//! pipeline by writing and reading random blobs through:
//!
//!   Layer 1 — FUSE mount  : tokio::fs I/O on the mounted vault
//!   Layer 2 — S3 gateway  : S3-protocol PUT/GET via teagarden-s3 (opt-in)
//!
//! For each layer, tests run in parallel across a range of blob sizes including
//! random blobs, all-zeros, and a repeating pattern (tests compression path).
//! SHA-256 of every plaintext blob is verified after retrieval.
//! Results are written as JSONL for post-analysis.
//!
//! Required:
//!   STACK_TEST_MOUNT  — path to the mounted teagarden vault (default: ~/vault)
//!
//! Optional:
//!   STACK_TEST_SIZES  — comma-separated byte sizes (default: built-in ladder)
//!   STACK_TEST_PAR    — parallelism per layer (default: 8)
//!   STACK_TEST_S3     — set to "1" to run the S3 layer (default: off)
//!   STACK_TEST_KEEP   — set to "1" to keep test files after the run

#![deny(missing_docs)]
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use tracing::{error, info, warn};

const DEFAULT_SIZES: &[usize] = &[
    256,               // 256 B  — tiny / metadata path
    4 * 1024,          // 4 KB   — single small block
    64 * 1024,         // 64 KB  — medium
    512 * 1024,        // 512 KB — just under 1 MB block target
    1024 * 1024,       // 1 MB   — exactly one block
    5 * 1024 * 1024,   // 5 MB   — multi-block
    20 * 1024 * 1024,  // 20 MB  — larger multi-block
    100 * 1024 * 1024, // 100 MB — large upload
];

const DEFAULT_PAR: usize = 8;

// ---------------------------------------------------------------------------
// Result record
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TestRecord {
    timestamp: String,
    layer: String,
    test_case: String,
    size_bytes: usize,
    filename: String,
    sha256_expected: String,
    sha256_actual: String,
    verified: bool,
    write_ms: u128,
    read_ms: u128,
    throughput_mbps_write: f64,
    throughput_mbps_read: f64,
    error: Option<String>,
}

fn throughput(bytes: usize, ms: u128) -> f64 {
    if ms == 0 {
        return 0.0;
    }
    (bytes as f64 / (1024.0 * 1024.0)) / (ms as f64 / 1000.0)
}

impl TestRecord {
    fn error(
        layer: &str,
        test_case: &str,
        size: usize,
        filename: String,
        expected: String,
        err: String,
        write_ms: u128,
    ) -> Self {
        Self {
            timestamp: now_rfc3339(),
            layer: layer.into(),
            test_case: test_case.into(),
            size_bytes: size,
            filename,
            sha256_expected: expected,
            sha256_actual: String::new(),
            verified: false,
            write_ms,
            read_ms: 0,
            throughput_mbps_write: throughput(size, write_ms),
            throughput_mbps_read: 0.0,
            error: Some(err),
        }
    }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "stack_test=info,teagarden_s3=warn".into()),
        )
        .init();

    load_dotenv();

    let mount = std::env::var("STACK_TEST_MOUNT")
        .unwrap_or_else(|_| dirs_home().join("vault").to_string_lossy().into_owned());
    let mount = PathBuf::from(&mount);
    anyhow::ensure!(
        mount.exists(),
        "vault mount point not found: {} — is the volume mounted?",
        mount.display()
    );

    let sizes = parse_sizes()?;
    let par: usize = std::env::var("STACK_TEST_PAR")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PAR);
    let run_s3 = std::env::var("STACK_TEST_S3").unwrap_or_default() == "1";
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(!run_s3, "STACK_TEST_S3 requires Linux");
    let keep_files = std::env::var("STACK_TEST_KEEP").unwrap_or_default() == "1";

    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let test_dir = mount.join(format!(".stack-test-{stamp}"));
    tokio::fs::create_dir_all(&test_dir)
        .await
        .with_context(|| format!("mkdir {}", test_dir.display()))?;
    info!("test dir: {}", test_dir.display());
    info!("sizes: {sizes:?}");
    info!("parallelism: {par}");

    let out_path = format!("stack-test-{stamp}.jsonl");
    info!("results → {out_path}");

    let mut all_records: Vec<TestRecord> = Vec::new();

    // ── Layer 1: FUSE ─────────────────────────────────────────────────────
    info!("=== Layer 1: FUSE write/read via mounted vault ===");
    let fuse_dir = test_dir.join("fuse");
    tokio::fs::create_dir_all(&fuse_dir).await?;
    all_records.extend(run_fuse_layer(&fuse_dir, &sizes, par).await);

    // ── Layer 2: S3 ───────────────────────────────────────────────────────
    if run_s3 {
        info!("=== Layer 2: S3 gateway over vault directory ===");
        #[cfg(target_os = "linux")]
        match run_s3_layer(&test_dir, &sizes, par).await {
            Ok(recs) => all_records.extend(recs),
            Err(e) => warn!("S3 layer failed: {e:#}"),
        }
    } else {
        info!("S3 layer skipped (set STACK_TEST_S3=1 to enable)");
    }

    // ── Cleanup ──────────────────────────────────────────────────────────
    if !keep_files {
        if let Err(e) = tokio::fs::remove_dir_all(&test_dir).await {
            warn!("cleanup failed: {e}");
        } else {
            info!("cleaned up {}", test_dir.display());
        }
    }

    // ── JSONL output ─────────────────────────────────────────────────────
    let jsonl: String = all_records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&out_path, jsonl).context("write JSONL")?;

    print_summary(&all_records);
    println!("Results written to {out_path}");

    let fail = all_records
        .iter()
        .filter(|r| !r.verified || r.error.is_some())
        .count();
    if fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Layer 1 — FUSE
// ---------------------------------------------------------------------------

async fn run_fuse_layer(dir: &Path, sizes: &[usize], par: usize) -> Vec<TestRecord> {
    let sem = Arc::new(Semaphore::new(par));
    let mut handles = Vec::new();

    // Random blobs across the size ladder
    for &size in sizes {
        let dir = dir.to_path_buf();
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire().await.unwrap();
            fuse_roundtrip(dir, size, "random", BlobKind::Random).await
        }));
    }

    // All-zeros 1 MB (tests compression / zero-block fast path)
    {
        let dir = dir.to_path_buf();
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire().await.unwrap();
            fuse_roundtrip(dir, 1024 * 1024, "zeros", BlobKind::Zeros).await
        }));
    }

    // Repeating byte pattern 5 MB (highly compressible)
    {
        let dir = dir.to_path_buf();
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire().await.unwrap();
            fuse_roundtrip(dir, 5 * 1024 * 1024, "pattern", BlobKind::Pattern).await
        }));
    }

    collect_handles(handles, "fuse").await
}

enum BlobKind {
    Random,
    Zeros,
    Pattern,
}

fn make_blob(kind: &BlobKind, size: usize) -> Vec<u8> {
    match kind {
        BlobKind::Random => {
            let mut b = vec![0u8; size];
            rand::thread_rng().fill_bytes(&mut b);
            b
        }
        BlobKind::Zeros => vec![0u8; size],
        BlobKind::Pattern => {
            let pat: Vec<u8> = (0u8..=255).collect();
            pat.iter().cycle().take(size).copied().collect()
        }
    }
}

async fn fuse_roundtrip(
    dir: PathBuf,
    size: usize,
    test_case: &'static str,
    kind: BlobKind,
) -> TestRecord {
    let filename = format!("fuse-{test_case}-{size}-{}.bin", rand_hex(8));
    let path = dir.join(&filename);

    let blob = make_blob(&kind, size);
    let expected = sha256_hex(&blob);

    info!("FUSE write {size} bytes [{test_case}] → {}", path.display());
    let t0 = Instant::now();
    if let Err(e) = tokio::fs::write(&path, &blob).await {
        let msg = format!("write failed: {e}");
        error!("{msg}");
        return TestRecord::error("fuse", test_case, size, filename, expected, msg, 0);
    }
    let write_ms = t0.elapsed().as_millis();

    let t1 = Instant::now();
    let readback = match tokio::fs::read(&path).await {
        Ok(b) => b,
        Err(e) => {
            let msg = format!("read failed: {e}");
            error!("{msg}");
            return TestRecord::error("fuse", test_case, size, filename, expected, msg, write_ms);
        }
    };
    let read_ms = t1.elapsed().as_millis();

    let actual = sha256_hex(&readback);
    let verified = actual == expected;
    if !verified {
        error!("FUSE hash mismatch [{test_case}] {size}B: want={expected} got={actual}");
    } else {
        info!(
            "FUSE {size}B [{test_case}] ✓  write={}ms ({:.1}MB/s)  read={}ms ({:.1}MB/s)",
            write_ms,
            throughput(size, write_ms),
            read_ms,
            throughput(size, read_ms),
        );
    }

    TestRecord {
        timestamp: now_rfc3339(),
        layer: "fuse".into(),
        test_case: test_case.into(),
        size_bytes: size,
        filename,
        sha256_expected: expected,
        sha256_actual: actual,
        verified,
        write_ms,
        read_ms,
        throughput_mbps_write: throughput(size, write_ms),
        throughput_mbps_read: throughput(size, read_ms),
        error: if verified {
            None
        } else {
            Some("hash mismatch".into())
        },
    }
}

// ---------------------------------------------------------------------------
// Layer 2 — S3 gateway
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
async fn run_s3_layer(test_dir: &Path, sizes: &[usize], par: usize) -> Result<Vec<TestRecord>> {
    use teagarden_s3::gateway::{GatewayConfig, S3Gateway};
    use teagarden_s3::volume::LocalFsVolumeHandle;

    let s3_dir = test_dir.join("s3-backing");
    tokio::fs::create_dir_all(&s3_dir).await?;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let access_key = "stacktest".to_string();
    let secret_key = "stacktest-secret-32-bytes-xx0000".to_string();
    let region = "us-east-1".to_string();

    let volume = Arc::new(LocalFsVolumeHandle::new(s3_dir.clone()));
    let config = GatewayConfig {
        bind: addr,
        access_key: access_key.clone(),
        secret_key: secret_key.clone(),
        region: region.clone(),
    };
    let router = S3Gateway::new(volume, config).router();
    tokio::spawn(async move {
        axum::serve(listener, router).await.ok();
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    info!("S3 gateway at {base_url}");

    // Create the test bucket
    {
        let burl = format!("{base_url}/stack-bucket");
        let now_str = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let date_str = &now_str[..8];
        let region2 = region.clone();
        let sk2 = secret_key.clone();
        let ak2 = access_key.clone();
        let key2 = make_signing_key(&sk2, date_str, &region2, "s3");
        let scope = format!("{date_str}/{region2}/s3/aws4_request");
        let can = format!("PUT\n/stack-bucket\n\nhost:127.0.0.1:{}\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:{now_str}\n\nhost;x-amz-content-sha256;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", addr.port());
        let sts = format!(
            "AWS4-HMAC-SHA256\n{now_str}\n{scope}\n{}",
            sha256_hex(can.as_bytes())
        );
        let sig = hex::encode(hmac_sha256(&key2, sts.as_bytes()));
        let auth = format!("AWS4-HMAC-SHA256 Credential={ak2}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}");
        let _ = reqwest::Client::new()
            .put(&burl)
            .header("host", format!("127.0.0.1:{}", addr.port()))
            .header("x-amz-date", &now_str)
            .header(
                "x-amz-content-sha256",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            )
            .header("authorization", auth)
            .body(vec![])
            .send()
            .await;
    }

    let sem = Arc::new(Semaphore::new(par));
    let mut handles = Vec::new();

    for &size in sizes {
        let base_url = base_url.clone();
        let access_key = access_key.clone();
        let secret_key = secret_key.clone();
        let region = region.clone();
        let port = addr.port();
        let sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _p = sem.acquire().await.unwrap();
            s3_roundtrip(&base_url, port, &access_key, &secret_key, &region, size).await
        }));
    }

    let records = collect_handles(handles, "s3").await;
    if let Err(e) = tokio::fs::remove_dir_all(&s3_dir).await {
        warn!("S3 backing dir cleanup failed: {e}");
    }
    Ok(records)
}

#[cfg(target_os = "linux")]
async fn s3_roundtrip(
    base_url: &str,
    port: u16,
    access_key: &str,
    secret_key: &str,
    region: &str,
    size: usize,
) -> TestRecord {
    let obj_key = format!("stack-s3-{size}-{}.bin", rand_hex(8));
    let url = format!("{base_url}/stack-bucket/{obj_key}");
    let host = format!("127.0.0.1:{port}");

    let mut blob = vec![0u8; size];
    rand::thread_rng().fill_bytes(&mut blob);
    let expected = sha256_hex(&blob);

    info!("S3 PUT {size}B → {url}");
    let t0 = Instant::now();
    let put_res = s3_put(&url, &host, access_key, secret_key, region, &obj_key, blob).await;
    let write_ms = t0.elapsed().as_millis();
    if let Err(e) = put_res {
        let msg = format!("PUT failed: {e:#}");
        error!("{msg}");
        return TestRecord::error("s3", "random", size, obj_key, expected, msg, write_ms);
    }

    let t1 = Instant::now();
    let get_res = s3_get(&url, &host, access_key, secret_key, region, &obj_key).await;
    let read_ms = t1.elapsed().as_millis();
    match get_res {
        Err(e) => {
            let msg = format!("GET failed: {e:#}");
            error!("{msg}");
            TestRecord::error("s3", "random", size, obj_key, expected, msg, write_ms)
        }
        Ok(body) => {
            let actual = sha256_hex(&body);
            let verified = actual == expected;
            if !verified {
                error!("S3 hash mismatch {size}B: want={expected} got={actual}");
            } else {
                info!(
                    "S3 {size}B ✓  write={}ms ({:.1}MB/s)  read={}ms ({:.1}MB/s)",
                    write_ms,
                    throughput(size, write_ms),
                    read_ms,
                    throughput(size, read_ms),
                );
            }
            TestRecord {
                timestamp: now_rfc3339(),
                layer: "s3".into(),
                test_case: "random".into(),
                size_bytes: size,
                filename: obj_key,
                sha256_expected: expected,
                sha256_actual: actual,
                verified,
                write_ms,
                read_ms,
                throughput_mbps_write: throughput(size, write_ms),
                throughput_mbps_read: throughput(size, read_ms),
                error: if verified {
                    None
                } else {
                    Some("hash mismatch".into())
                },
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal SigV4 S3 PUT / GET
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
async fn s3_put(
    url: &str,
    host: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    obj_key: &str,
    body: Vec<u8>,
) -> Result<()> {
    let body_hash = sha256_hex(&body);
    let (date_str, dt_str) = amz_dates();
    let scope = format!("{date_str}/{region}/s3/aws4_request");
    let signing_key = make_signing_key(secret_key, &date_str, region, "s3");
    let content_len = body.len().to_string();

    let can = format!(
        "PUT\n/{obj_key}\n\ncontent-length:{content_len}\nhost:{host}\n\
         x-amz-content-sha256:{body_hash}\nx-amz-date:{dt_str}\n\n\
         content-length;host;x-amz-content-sha256;x-amz-date\n{body_hash}"
    );
    let sts = format!(
        "AWS4-HMAC-SHA256\n{dt_str}\n{scope}\n{}",
        sha256_hex(can.as_bytes())
    );
    let sig = hex::encode(hmac_sha256(&signing_key, sts.as_bytes()));
    let auth = format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders=content-length;host;x-amz-content-sha256;x-amz-date, Signature={sig}");

    let resp = reqwest::Client::new()
        .put(url)
        .header("host", host)
        .header("content-length", &content_len)
        .header("x-amz-date", &dt_str)
        .header("x-amz-content-sha256", &body_hash)
        .header("authorization", auth)
        .body(body)
        .send()
        .await?;

    if !resp.status().is_success() {
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        anyhow::bail!("HTTP {st}: {txt}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn s3_get(
    url: &str,
    host: &str,
    access_key: &str,
    secret_key: &str,
    region: &str,
    obj_key: &str,
) -> Result<Vec<u8>> {
    let payload_hash = "UNSIGNED-PAYLOAD";
    let (date_str, dt_str) = amz_dates();
    let scope = format!("{date_str}/{region}/s3/aws4_request");
    let signing_key = make_signing_key(secret_key, &date_str, region, "s3");

    let can = format!(
        "GET\n/{obj_key}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\n\
         x-amz-date:{dt_str}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload_hash}"
    );
    let sts = format!(
        "AWS4-HMAC-SHA256\n{dt_str}\n{scope}\n{}",
        sha256_hex(can.as_bytes())
    );
    let sig = hex::encode(hmac_sha256(&signing_key, sts.as_bytes()));
    let auth = format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}");

    let resp = reqwest::Client::new()
        .get(url)
        .header("host", host)
        .header("x-amz-date", &dt_str)
        .header("x-amz-content-sha256", payload_hash)
        .header("authorization", auth)
        .send()
        .await?;

    if !resp.status().is_success() {
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        anyhow::bail!("HTTP {st}: {txt}");
    }
    Ok(resp.bytes().await?.to_vec())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn collect_handles(
    handles: Vec<tokio::task::JoinHandle<TestRecord>>,
    layer: &str,
) -> Vec<TestRecord> {
    let mut records = Vec::new();
    for h in handles {
        match h.await {
            Ok(rec) => records.push(rec),
            Err(e) => error!("{layer} task panicked: {e}"),
        }
    }
    records
}

#[cfg(target_os = "linux")]
fn amz_dates() -> (String, String) {
    let now = chrono::Utc::now();
    (
        now.format("%Y%m%d").to_string(),
        now.format("%Y%m%dT%H%M%SZ").to_string(),
    )
}

#[cfg(target_os = "linux")]
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    type H = Hmac<sha2::Sha256>;
    let mut mac = H::new_from_slice(key).expect("any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(target_os = "linux")]
fn make_signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let kd = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let kr = hmac_sha256(&kd, region.as_bytes());
    let ks = hmac_sha256(&kr, service.as_bytes());
    hmac_sha256(&ks, b"aws4_request")
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339()
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"))
}

fn parse_sizes() -> Result<Vec<usize>> {
    if let Ok(s) = std::env::var("STACK_TEST_SIZES") {
        s.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<usize>().with_context(|| format!("bad size: {s}")))
            .collect()
    } else {
        Ok(DEFAULT_SIZES.to_vec())
    }
}

fn load_dotenv() {
    let path = dirs_home().join(".config/teagarden/.env");
    let Ok(content) = std::fs::read_to_string(&path) else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            let v = v.trim().trim_matches('"');
            if std::env::var(k).is_err() {
                std::env::set_var(k, v);
            }
        }
    }
}

fn print_summary(records: &[TestRecord]) {
    let pass = records
        .iter()
        .filter(|r| r.verified && r.error.is_none())
        .count();
    let fail = records.len() - pass;
    println!("\n=== Stack test summary ===");
    println!("Total: {}  Pass: {}  Fail: {}", records.len(), pass, fail);

    for layer in &["fuse", "s3"] {
        let lr: Vec<_> = records.iter().filter(|r| r.layer == *layer).collect();
        if lr.is_empty() {
            continue;
        }
        println!("\n  Layer: {layer}");
        for rec in &lr {
            let ok = if rec.verified && rec.error.is_none() {
                "PASS"
            } else {
                "FAIL"
            };
            println!(
                "    [{ok}] {sz:>12}B  [{tc:>7}]  \
                 write={wm:>5}ms ({wr:>5.1}MB/s)  read={rm:>5}ms ({rr:>5.1}MB/s){e}",
                sz = rec.size_bytes,
                tc = rec.test_case,
                wm = rec.write_ms,
                wr = rec.throughput_mbps_write,
                rm = rec.read_ms,
                rr = rec.throughput_mbps_read,
                e = rec
                    .error
                    .as_deref()
                    .map(|e| format!("  ERR: {e}"))
                    .unwrap_or_default(),
            );
        }
    }
    println!();
}
