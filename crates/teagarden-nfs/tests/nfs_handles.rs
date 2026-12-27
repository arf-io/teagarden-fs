#![cfg(target_os = "linux")]

//! File-handle authentication. The gateway used to hand out handles that were an
//! inode number in 8 bytes followed by zeros, so a client that never mounted could
//! build one, and a handle for an inode the server did not know resolved to the
//! export root. Handles are now sealed with a keyed MAC at the wire boundary.
//!
//! Every test drives the real server over TCP with a hand-written NFSv3 client.

mod common;

use common::*;
use tokio::net::TcpStream;

use teagarden_nfs::vfs::{FileHandle, Vfs};

/// The handle the old code put on the wire for inode `ino`: 64 bytes, inode in
/// little endian, rest zero.
fn legacy_handle(ino: u64) -> Vec<u8> {
    FileHandle::from_inode(ino).0.to_vec()
}

#[tokio::test]
async fn a_handle_obtained_through_mount_and_lookup_still_works() {
    let fx = start_server().await;
    std::fs::write(fx.dir.path().join("a.txt"), b"hello handles").unwrap();
    let mut s = TcpStream::connect(fx.addr).await.unwrap();
    let root = mount_root_fh(&mut s).await;
    assert_eq!(getattr_status(&mut s, &root).await, NFS3_OK);
    let (stat, fh) = lookup(&mut s, &root, "a.txt").await;
    assert_eq!(stat, NFS3_OK);
    let (stat, data) = read(&mut s, &fh, 0, 64).await;
    assert_eq!(stat, NFS3_OK);
    assert_eq!(data, b"hello handles");
}

#[tokio::test]
async fn a_handle_built_by_hand_without_mounting_is_refused() {
    let fx = start_server().await;
    std::fs::write(fx.dir.path().join("secret.txt"), b"not for you").unwrap();
    let mut s = TcpStream::connect(fx.addr).await.unwrap();
    // Never calls MOUNT. Guesses the root inode (1) and the first allocated one (2).
    assert_eq!(
        getattr_status(&mut s, &legacy_handle(1)).await,
        NFS3ERR_BADHANDLE
    );
    let (stat, _) = lookup(&mut s, &legacy_handle(1), "secret.txt").await;
    assert_eq!(stat, NFS3ERR_BADHANDLE);
    let (stat, data) = read(&mut s, &legacy_handle(2), 0, 64).await;
    assert_eq!(stat, NFS3ERR_BADHANDLE);
    assert!(data.is_empty());
    // Other shapes of guess: empty, short, all zero, all ones, oversize.
    for guess in [
        vec![],
        vec![1u8, 0, 0, 0, 0, 0, 0, 0],
        vec![0u8; 64],
        vec![0xffu8; 64],
        vec![0u8; 200],
    ] {
        assert_ne!(
            getattr_status(&mut s, &guess).await,
            NFS3_OK,
            "guess of {} bytes was accepted",
            guess.len()
        );
    }
}

#[tokio::test]
async fn changing_any_byte_of_a_valid_handle_invalidates_it() {
    let fx = start_server().await;
    std::fs::write(fx.dir.path().join("a.txt"), b"x").unwrap();
    let mut s = TcpStream::connect(fx.addr).await.unwrap();
    let root = mount_root_fh(&mut s).await;
    let (_, fh) = lookup(&mut s, &root, "a.txt").await;
    for fh in [&root, &fh] {
        assert_eq!(getattr_status(&mut s, fh).await, NFS3_OK);
        for i in 0..fh.len() {
            for bit in [0x01u8, 0x80] {
                let mut bad = fh.clone();
                bad[i] ^= bit;
                assert_ne!(
                    getattr_status(&mut s, &bad).await,
                    NFS3_OK,
                    "byte {i} ^ {bit:#x} of a {}-byte handle was accepted",
                    fh.len()
                );
            }
        }
        // Truncated and extended copies.
        assert_ne!(getattr_status(&mut s, &fh[..fh.len() - 1]).await, NFS3_OK);
        let mut longer = fh.clone();
        longer.push(0);
        assert_ne!(getattr_status(&mut s, &longer).await, NFS3_OK);
    }
}

#[tokio::test]
async fn a_handle_from_another_server_instance_is_stale() {
    let a = start_server().await;
    let b = start_server().await;
    let mut sa = TcpStream::connect(a.addr).await.unwrap();
    let mut sb = TcpStream::connect(b.addr).await.unwrap();
    let root_a = mount_root_fh(&mut sa).await;
    let root_b = mount_root_fh(&mut sb).await;
    assert_ne!(root_a, root_b, "two servers issued the same root handle");
    assert_eq!(getattr_status(&mut sb, &root_b).await, NFS3_OK);
    assert_eq!(
        getattr_status(&mut sb, &root_a).await,
        NFS3ERR_STALE,
        "a handle issued by a different server (or before a restart) must be stale"
    );
}

#[tokio::test]
async fn an_unknown_inode_is_stale_not_the_export_root() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"x").unwrap();
    let vfs = teagarden_nfs::LocalFsVfs::new(dir.path());
    let err = vfs
        .getattr(&FileHandle::from_inode(424242))
        .await
        .expect_err("an inode this server never issued must not resolve");
    assert_eq!(err.stat, teagarden_nfs::error::NfsStat::Stale);
    let err = vfs
        .lookup(&FileHandle::from_inode(424242), "a.txt")
        .await
        .expect_err("lookup under an unknown directory handle must fail");
    assert_eq!(err.stat, teagarden_nfs::error::NfsStat::Stale);
}
