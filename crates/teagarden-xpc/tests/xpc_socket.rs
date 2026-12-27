//! The daemon over its real Unix socket (Linux: the volume backend is a real
//! directory through `teagarden_s3::local_volume::LocalFsVolumeHandle`).
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use teagarden_s3::local_volume::LocalFsVolumeHandle;
use teagarden_xpc::proto::{decode_response, encode_request, Request, Response};
use teagarden_xpc::server::XpcServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

async fn start(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let socket = dir.path().join("daemon.sock");
    let served = dir.path().join("vol");
    std::fs::create_dir(&served).unwrap();
    let volume = Arc::new(LocalFsVolumeHandle::try_new(&served).unwrap());
    let server = XpcServer::new(&socket, volume);
    tokio::spawn(async move {
        let _ = server.serve().await;
    });
    for _ in 0..100 {
        if socket.exists() {
            // `exists` is true as soon as bind() returns; give chmod a moment.
            tokio::time::sleep(Duration::from_millis(50)).await;
            return socket;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("daemon did not create its socket");
}

async fn call(stream: &mut UnixStream, req: &Request) -> Response {
    let body = encode_request(req).unwrap();
    stream
        .write_all(&(body.len() as u32).to_le_bytes())
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).await.unwrap();
    let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
    stream.read_exact(&mut buf).await.unwrap();
    decode_response(&buf).unwrap()
}

#[tokio::test]
async fn the_socket_is_owner_only_whatever_the_umask() {
    let dir = tempfile::tempdir().unwrap();
    let socket = start(&dir).await;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "socket mode is {mode:o}");
}

#[tokio::test]
async fn a_request_over_the_socket_reaches_the_volume() {
    let dir = tempfile::tempdir().unwrap();
    let socket = start(&dir).await;
    let mut stream = UnixStream::connect(&socket).await.unwrap();

    // Upload, then read back through a second request on the same connection.
    let up = call(
        &mut stream,
        &Request::Upload {
            path: "docs/readme.txt".into(),
            data: b"hello".to_vec(),
        },
    )
    .await;
    assert!(matches!(up, Response::FileId(_)), "{up:?}");
    let down = call(
        &mut stream,
        &Request::Download {
            file_id: "docs/readme.txt".into(),
            offset: 0,
            length: 0,
        },
    )
    .await;
    let Response::Data(bytes) = down else {
        panic!("expected Data, got {down:?}")
    };
    assert_eq!(bytes, b"hello");
    // And it is on disk where the volume says it is.
    assert_eq!(
        std::fs::read(dir.path().join("vol/docs/readme.txt")).unwrap(),
        b"hello"
    );
}
