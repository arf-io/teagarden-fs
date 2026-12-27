#![cfg(target_os = "linux")]

//! Local-user enforcement. A volume is mounted by one user and FUSE keeps it
//! private to that user, but the gateway used to serve every connection from
//! 127.0.0.1 (the default `allowed_clients`), so any other local user could read
//! and write the volume through it. The server now resolves the owner of the
//! client socket from the kernel and refuses anyone but `allowed_local_uid`.
//!
//! The server and the client run as the same user here, so "another user" is
//! modelled by configuring a different `allowed_local_uid`: the real owner of the
//! real socket, read from `/proc/net/tcp`, is compared with it.

mod common;

use common::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn my_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// `true` when the server answered a MOUNT NULL ping; `false` when it dropped us.
async fn is_served(addr: std::net::SocketAddr) -> bool {
    let mut s = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => return false,
    };
    call(&mut s, build_call(1, MOUNT_PROG, MOUNT_VERS, 0, &[]))
        .await
        .is_ok()
}

#[tokio::test]
async fn the_default_admits_the_user_the_server_runs_as() {
    let fx = start_server().await;
    assert!(is_served(fx.addr).await);
    let mut s = TcpStream::connect(fx.addr).await.unwrap();
    let root = mount_root_fh(&mut s).await;
    assert_eq!(getattr_status(&mut s, &root).await, NFS3_OK);
}

#[tokio::test]
async fn a_local_client_owned_by_another_uid_is_refused() {
    let other = my_uid().wrapping_add(1);
    let fx = start_server_with(|c| teagarden_nfs::server::ServerConfig {
        allowed_local_uid: Some(other),
        ..c
    })
    .await;
    std::fs::write(fx.dir.path().join("secret.txt"), b"private").unwrap();
    assert!(
        !is_served(fx.addr).await,
        "a client owned by uid {} was served although only uid {other} is allowed",
        my_uid()
    );
}

#[tokio::test]
async fn disabling_the_check_is_explicit() {
    let other = my_uid().wrapping_add(1);
    let _ = other;
    let fx = start_server_with(|c| teagarden_nfs::server::ServerConfig {
        allowed_local_uid: None,
        ..c
    })
    .await;
    assert!(is_served(fx.addr).await);
}

#[tokio::test]
async fn an_auth_sys_uid_claim_does_not_change_the_answer() {
    // The client names whatever uid it likes in AUTH_SYS; the server must go by
    // the socket owner. Claim the allowed uid from a refused connection and a
    // refused uid from an allowed one.
    let other = my_uid().wrapping_add(1);
    let refused = start_server_with(|c| teagarden_nfs::server::ServerConfig {
        allowed_local_uid: Some(other),
        ..c
    })
    .await;
    let mut s = TcpStream::connect(refused.addr).await.unwrap();
    let cred = auth_sys(other);
    let msg = build_call_with_cred(1, MOUNT_PROG, MOUNT_VERS, 0, &cred, &[]);
    let _ = s.write_all(&wrap_record(&msg)).await;
    assert!(
        read_record(&mut s).await.is_err(),
        "claiming uid {other} in AUTH_SYS got a refused client served"
    );

    let allowed = start_server().await;
    let mut s = TcpStream::connect(allowed.addr).await.unwrap();
    let cred = auth_sys(other);
    let msg = build_call_with_cred(1, MOUNT_PROG, MOUNT_VERS, 0, &cred, &[]);
    assert!(
        call(&mut s, msg).await.is_ok(),
        "an allowed client was refused for the uid in its AUTH_SYS credential"
    );
}

/// An AUTH_SYS `opaque_auth` (flavor 1) claiming `uid`.
fn auth_sys(uid: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&be(0)); // stamp
    body.extend_from_slice(&xdr_bytes(b"host"));
    body.extend_from_slice(&be(uid));
    body.extend_from_slice(&be(uid));
    body.extend_from_slice(&be(0)); // no auxiliary gids
    let mut cred = Vec::new();
    cred.extend_from_slice(&be(1)); // AUTH_SYS
    cred.extend_from_slice(&xdr_bytes(&body));
    cred
}

#[tokio::test]
async fn an_unsupported_auth_flavor_is_denied_not_ignored() {
    let fx = start_server().await;
    let mut s = TcpStream::connect(fx.addr).await.unwrap();
    // RPCSEC_GSS (6): the gateway implements no Kerberos.
    let mut cred = Vec::new();
    cred.extend_from_slice(&be(6));
    cred.extend_from_slice(&xdr_bytes(b"gss"));
    let reply = call(
        &mut s,
        build_call_with_cred(1, MOUNT_PROG, MOUNT_VERS, 0, &cred, &[]),
    )
    .await
    .expect("a denial reply");
    assert_eq!(u32_at(&reply, 4), 1, "REPLY");
    assert_eq!(u32_at(&reply, 8), 1, "MSG_DENIED");
    assert_eq!(u32_at(&reply, 12), 1, "AUTH_ERROR");
}
