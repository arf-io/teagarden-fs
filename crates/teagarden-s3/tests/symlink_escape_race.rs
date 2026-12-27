#![cfg(target_os = "linux")]

// Regression test for the A2 TOCTOU fix: the S3 gateway resolves every path
// beneath its export root with openat2(RESOLVE_BENEATH), so a symlink swapped in
// concurrently cannot redirect an operation outside the volume.
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use teagarden_s3::volume::{LocalFsVolumeHandle, VolumeHandle};

// Live race: one thread flips root/sub between a real dir and an absolute
// symlink to an outside dir, while worker tasks hammer put/get/list/delete on
// "sub/..." keys. Assert nothing is ever created/read outside the volume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_symlink_swap_never_escapes() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    // A canary secret outside the volume.
    std::fs::write(outside.path().join("SECRET"), b"top-secret").unwrap();
    let outside_p: PathBuf = outside.path().to_path_buf();

    let vol = Arc::new(LocalFsVolumeHandle::new(root.path()));
    let stop = Arc::new(AtomicBool::new(false));

    // Attacker thread: flip root/sub between real dir and escaping symlink.
    let root_p = root.path().to_path_buf();
    let out_for_swap = outside_p.clone();
    let stop2 = stop.clone();
    let swapper = std::thread::spawn(move || {
        let sub = root_p.join("sub");
        while !stop2.load(Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(&sub);
            let _ = std::fs::remove_file(&sub);
            let _ = std::fs::create_dir(&sub);
            let _ = std::fs::remove_dir_all(&sub);
            let _ = std::fs::remove_file(&sub);
            let _ = symlink(&out_for_swap, &sub);
            let _ = std::fs::remove_file(&sub);
        }
    });

    // Workers: put/get/list/delete through the possibly-swapped component.
    let mut handles = Vec::new();
    for w in 0..4 {
        let vol = vol.clone();
        handles.push(tokio::spawn(async move {
            for i in 0..2000 {
                let key = format!("sub/w{w}_{i}.bin");
                let _ = vol.put_object(&key, b"payload".to_vec()).await;
                let _ = vol.get_object(&key).await;
                let _ = vol.list_objects("sub").await;
                let _ = vol.delete_object(&key).await;
                let _ = vol.list_objects("").await; // full walk
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();

    // Canary intact and nothing created outside.
    assert_eq!(
        std::fs::read(outside_p.join("SECRET")).unwrap(),
        b"top-secret",
        "outside secret must be untouched"
    );
    let mut escaped = Vec::new();
    for e in std::fs::read_dir(&outside_p).unwrap() {
        escaped.push(e.unwrap().file_name());
    }
    assert_eq!(
        escaped.len(),
        1,
        "only SECRET should exist outside; found {escaped:?}"
    );
}
