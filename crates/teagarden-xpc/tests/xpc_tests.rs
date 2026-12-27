//! Protocol round-trips run everywhere. The handler tests need a real volume
//! backend, and the only one (`teagarden_s3::local_volume::LocalFsVolumeHandle`)
//! exists on Linux, so they are Linux-only.

use teagarden_xpc::proto::{
    decode_request, decode_response, encode_request, encode_response, Change, ChangeOp, Entry,
    EntryMeta, Request, Response,
};

fn sample_entry() -> Entry {
    Entry {
        file_id: "fid-001".to_string(),
        name: "file.txt".to_string(),
        is_dir: false,
        size: 1024,
        modified_secs: 1700000000,
        version_content: vec![0xde, 0xad, 0xbe, 0xef],
        version_meta: 42,
    }
}

fn sample_entry_meta() -> EntryMeta {
    EntryMeta {
        file_id: "fid-002".to_string(),
        name: "dir".to_string(),
        is_dir: true,
        size: 0,
        modified_secs: 1700000001,
        version_content: vec![0xca, 0xfe],
        version_meta: 7,
    }
}

fn sample_change(op: ChangeOp) -> Change {
    Change {
        seq: 99,
        file_id: "fid-003".to_string(),
        op,
        timestamp_secs: 1700000002,
    }
}

// --- Request encode/decode roundtrips ---

#[test]
fn roundtrip_request_list() {
    let req = Request::List {
        path: "/foo/bar".to_string(),
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::List { path } if path == "/foo/bar"));
}

#[test]
fn roundtrip_request_stat() {
    let req = Request::Stat {
        path: "/some/path".to_string(),
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::Stat { path } if path == "/some/path"));
}

#[test]
fn roundtrip_request_download() {
    let req = Request::Download {
        file_id: "abc".to_string(),
        offset: 512,
        length: 4096,
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(
        matches!(decoded, Request::Download { file_id, offset, length }
            if file_id == "abc" && offset == 512 && length == 4096)
    );
}

#[test]
fn roundtrip_request_upload() {
    let req = Request::Upload {
        path: "/upload/me".to_string(),
        data: vec![1, 2, 3],
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(&decoded, Request::Upload { path, data }
            if path == "/upload/me" && data == &[1u8, 2, 3]));
}

#[test]
fn roundtrip_request_delete() {
    let req = Request::Delete {
        file_id: "del-id".to_string(),
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::Delete { file_id } if file_id == "del-id"));
}

#[test]
fn roundtrip_request_rename() {
    let req = Request::Rename {
        from: "/a".to_string(),
        to: "/b".to_string(),
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::Rename { from, to } if from == "/a" && to == "/b"));
}

#[test]
fn roundtrip_request_create_dir() {
    let req = Request::CreateDir {
        path: "/new/dir".to_string(),
    };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::CreateDir { path } if path == "/new/dir"));
}

#[test]
fn roundtrip_request_sync_anchor() {
    let req = Request::SyncAnchor;
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::SyncAnchor));
}

#[test]
fn roundtrip_request_changes() {
    let req = Request::Changes { since: 77 };
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    assert!(matches!(decoded, Request::Changes { since } if since == 77));
}

// --- Response encode/decode roundtrips ---

#[test]
fn roundtrip_response_entries() {
    let resp = Response::Entries(vec![sample_entry()]);
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    match decoded {
        Response::Entries(entries) => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].file_id, "fid-001");
            assert_eq!(entries[0].version_meta, 42);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn roundtrip_response_stat() {
    let resp = Response::Stat(sample_entry_meta());
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    match decoded {
        Response::Stat(meta) => {
            assert_eq!(meta.file_id, "fid-002");
            assert!(meta.is_dir);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn roundtrip_response_data() {
    let resp = Response::Data(vec![10, 20, 30]);
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    assert!(matches!(decoded, Response::Data(d) if d == vec![10u8, 20, 30]));
}

#[test]
fn roundtrip_response_file_id() {
    let resp = Response::FileId("my-file-id".to_string());
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    assert!(matches!(decoded, Response::FileId(id) if id == "my-file-id"));
}

#[test]
fn roundtrip_response_anchor() {
    let resp = Response::Anchor(12345);
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    assert!(matches!(decoded, Response::Anchor(n) if n == 12345));
}

#[test]
fn roundtrip_response_changeset() {
    let resp = Response::ChangeSet(vec![
        sample_change(ChangeOp::Created),
        sample_change(ChangeOp::Deleted),
    ]);
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    match decoded {
        Response::ChangeSet(changes) => {
            assert_eq!(changes.len(), 2);
            assert!(matches!(changes[0].op, ChangeOp::Created));
            assert!(matches!(changes[1].op, ChangeOp::Deleted));
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn roundtrip_response_ok() {
    let resp = Response::Ok;
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    assert!(matches!(decoded, Response::Ok));
}

#[test]
fn roundtrip_response_error() {
    let resp = Response::Error("something broke".to_string());
    let bytes = encode_response(&resp).unwrap();
    let decoded = decode_response(&bytes).unwrap();
    assert!(matches!(decoded, Response::Error(msg) if msg == "something broke"));
}

// --- Struct serialization roundtrips ---

#[test]
fn roundtrip_entry_struct() {
    let entry = sample_entry();
    let bytes = bincode::serialize(&entry).unwrap();
    let decoded: Entry = bincode::deserialize(&bytes).unwrap();
    assert_eq!(decoded.name, "file.txt");
    assert_eq!(decoded.version_content, vec![0xde, 0xad, 0xbe, 0xef]);
}

#[test]
fn roundtrip_entry_meta_struct() {
    let meta = sample_entry_meta();
    let bytes = bincode::serialize(&meta).unwrap();
    let decoded: EntryMeta = bincode::deserialize(&bytes).unwrap();
    assert_eq!(decoded.name, "dir");
    assert_eq!(decoded.size, 0);
}

#[test]
fn roundtrip_change_struct() {
    let change = sample_change(ChangeOp::Modified);
    let bytes = bincode::serialize(&change).unwrap();
    let decoded: Change = bincode::deserialize(&bytes).unwrap();
    assert_eq!(decoded.seq, 99);
    assert!(matches!(decoded.op, ChangeOp::Modified));
}

// --- ChangeOp variant serialization ---

#[test]
fn changeop_variants_serialize() {
    for op in [ChangeOp::Created, ChangeOp::Modified, ChangeOp::Deleted] {
        let bytes = bincode::serialize(&op).unwrap();
        let decoded: ChangeOp = bincode::deserialize(&bytes).unwrap();
        // Ensure the round-trip preserves the discriminant by encoding again and comparing
        let bytes2 = bincode::serialize(&decoded).unwrap();
        assert_eq!(bytes, bytes2);
    }
}

// --- Garbage decode returns Err ---

#[test]
fn decode_request_garbage_returns_err() {
    let garbage = b"not valid bincode at all \xff\xfe\x00\x01";
    let result = decode_request(garbage);
    assert!(result.is_err());
}

// --- Handler dispatch tests (Linux: they run against a real directory) ---

#[cfg(target_os = "linux")]
mod handler {
    use super::*;
    use std::sync::Arc;
    use teagarden_s3::local_volume::LocalFsVolumeHandle;
    use teagarden_xpc::handler::XpcHandler;
    use tempfile::TempDir;

    fn make_handler(dir: &TempDir) -> XpcHandler {
        let vol = Arc::new(LocalFsVolumeHandle::new(dir.path()));
        XpcHandler::new(vol)
    }

    #[tokio::test]
    async fn handler_list_returns_entries() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h
            .dispatch(Request::List {
                path: "".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Entries(_)));
    }

    #[tokio::test]
    async fn handler_stat_returns_error() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h
            .dispatch(Request::Stat {
                path: "nope.txt".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Error(_)));
    }

    #[tokio::test]
    async fn handler_download_returns_error() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h
            .dispatch(Request::Download {
                file_id: "missing.bin".to_string(),
                offset: 0,
                length: 10,
            })
            .await;
        assert!(matches!(resp, Response::Error(_)));
    }

    #[tokio::test]
    async fn handler_upload_returns_file_id() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h
            .dispatch(Request::Upload {
                path: "my/file.txt".to_string(),
                data: vec![1, 2, 3],
            })
            .await;
        assert!(matches!(resp, Response::FileId(_)));
    }

    #[tokio::test]
    async fn handler_delete_returns_ok() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        // delete is idempotent for missing keys
        let resp = h
            .dispatch(Request::Delete {
                file_id: "d1.txt".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Ok));
    }

    #[tokio::test]
    async fn handler_rename_returns_ok() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        // Upload first so rename has something to move
        h.dispatch(Request::Upload {
            path: "a.txt".to_string(),
            data: b"content".to_vec(),
        })
        .await;
        let resp = h
            .dispatch(Request::Rename {
                from: "a.txt".to_string(),
                to: "b.txt".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Ok));
    }

    #[tokio::test]
    async fn handler_create_dir_returns_ok() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h
            .dispatch(Request::CreateDir {
                path: "newdir".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Ok));
    }

    #[tokio::test]
    async fn handler_sync_anchor_returns_anchor() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h.dispatch(Request::SyncAnchor).await;
        // Anchor returns current unix timestamp — must be nonzero
        assert!(matches!(resp, Response::Anchor(ts) if ts > 0));
    }

    #[tokio::test]
    async fn handler_changes_returns_changeset() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);
        let resp = h.dispatch(Request::Changes { since: 0 }).await;
        assert!(matches!(resp, Response::ChangeSet(_)));
    }
}
