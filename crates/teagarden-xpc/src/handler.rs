use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use teagarden_s3::volume::VolumeHandle;

use crate::proto::{Change, ChangeOp, Entry, EntryMeta, Request, Response};

/// Dispatches decoded protocol requests against the backing volume.
pub struct XpcHandler {
    volume: Arc<dyn VolumeHandle>,
}

impl XpcHandler {
    /// Creates a handler that serves requests from the given volume.
    pub fn new(volume: Arc<dyn VolumeHandle>) -> Self {
        XpcHandler { volume }
    }

    /// Routes a single request to the matching volume operation and returns its response.
    pub async fn dispatch(&self, req: Request) -> Response {
        match req {
            Request::List { path } => self.handle_list(&path).await,
            Request::Stat { path } => self.handle_stat(&path).await,
            Request::Download {
                file_id,
                offset,
                length,
            } => self.handle_download(&file_id, offset, length).await,
            Request::Upload { path, data } => self.handle_upload(&path, data).await,
            Request::Delete { file_id } => self.handle_delete(&file_id).await,
            Request::Rename { from, to } => self.handle_rename(&from, &to).await,
            Request::CreateDir { path } => self.handle_create_dir(&path).await,
            Request::SyncAnchor => self.handle_sync_anchor().await,
            Request::Changes { since } => self.handle_changes(since).await,
        }
    }

    async fn handle_list(&self, path: &str) -> Response {
        tracing::debug!(%path, "XPC List");
        match self.volume.list_objects(path).await {
            Ok(objects) => {
                let entries = objects
                    .into_iter()
                    .map(|meta| {
                        let name = meta.key.rsplit('/').next().unwrap_or(&meta.key).to_string();
                        let modified_secs = meta.last_modified.timestamp().max(0) as u64;
                        Entry {
                            file_id: meta.key.clone(),
                            name,
                            is_dir: false,
                            size: meta.size,
                            modified_secs,
                            version_content: vec![],
                            version_meta: 0,
                        }
                    })
                    .collect();
                Response::Entries(entries)
            }
            Err(e) => Response::Error(format!("list error: {e}")),
        }
    }

    async fn handle_stat(&self, path: &str) -> Response {
        tracing::debug!(%path, "XPC Stat");
        match self.volume.head_object(path).await {
            Ok(Some(meta)) => {
                let name = path.rsplit('/').next().unwrap_or(path).to_string();
                let modified_secs = meta.last_modified.timestamp().max(0) as u64;
                Response::Stat(EntryMeta {
                    file_id: path.to_string(),
                    name,
                    is_dir: false,
                    size: meta.size,
                    modified_secs,
                    version_content: vec![],
                    version_meta: 0,
                })
            }
            Ok(None) => Response::Error(format!("not found: {path}")),
            Err(e) => Response::Error(format!("stat error: {e}")),
        }
    }

    async fn handle_download(&self, file_id: &str, offset: u64, length: u64) -> Response {
        tracing::debug!(%file_id, offset, length, "XPC Download");
        match self.volume.get_object(file_id).await {
            Ok(Some(data)) => {
                let start = (offset as usize).min(data.len());
                let end = if length == 0 {
                    data.len()
                } else {
                    (start + length as usize).min(data.len())
                };
                Response::Data(data[start..end].to_vec())
            }
            Ok(None) => Response::Error(format!("not found: {file_id}")),
            Err(e) => Response::Error(format!("download error: {e}")),
        }
    }

    async fn handle_upload(&self, path: &str, data: Vec<u8>) -> Response {
        tracing::debug!(%path, bytes = data.len(), "XPC Upload");
        match self.volume.put_object(path, data).await {
            Ok(()) => Response::FileId(path.to_string()),
            Err(e) => Response::Error(format!("upload error: {e}")),
        }
    }

    async fn handle_delete(&self, file_id: &str) -> Response {
        tracing::debug!(%file_id, "XPC Delete");
        match self.volume.delete_object(file_id).await {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(format!("delete error: {e}")),
        }
    }

    async fn handle_rename(&self, from: &str, to: &str) -> Response {
        tracing::debug!(%from, %to, "XPC Rename");
        // Read the old content.
        let data = match self.volume.get_object(from).await {
            Ok(Some(d)) => d,
            Ok(None) => return Response::Error(format!("not found: {from}")),
            Err(e) => return Response::Error(format!("rename read error: {e}")),
        };
        // Write under the new key.
        if let Err(e) = self.volume.put_object(to, data).await {
            return Response::Error(format!("rename write error: {e}"));
        }
        // Delete the old key.
        if let Err(e) = self.volume.delete_object(from).await {
            return Response::Error(format!("rename delete error: {e}"));
        }
        Response::Ok
    }

    async fn handle_create_dir(&self, path: &str) -> Response {
        tracing::debug!(%path, "XPC CreateDir");
        let keep_key = format!("{path}/.keep");
        match self.volume.put_object(&keep_key, vec![]).await {
            Ok(()) => Response::Ok,
            Err(e) => Response::Error(format!("mkdir error: {e}")),
        }
    }

    async fn handle_sync_anchor(&self) -> Response {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Response::Anchor(secs)
    }

    async fn handle_changes(&self, since: u64) -> Response {
        tracing::debug!(since, "XPC Changes");
        match self.volume.list_objects("").await {
            Ok(objects) => {
                let changes: Vec<Change> = objects
                    .into_iter()
                    .filter(|meta| meta.last_modified.timestamp().max(0) as u64 >= since)
                    .enumerate()
                    .map(|(seq, meta)| {
                        let timestamp_secs = meta.last_modified.timestamp().max(0) as u64;
                        Change {
                            seq: seq as u64,
                            file_id: meta.key,
                            op: ChangeOp::Modified,
                            timestamp_secs,
                        }
                    })
                    .collect();
                Response::ChangeSet(changes)
            }
            Err(e) => Response::Error(format!("changes error: {e}")),
        }
    }
}

// The volume backend these tests need (`LocalFsVolumeHandle`) exists on Linux only.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use teagarden_s3::local_volume::LocalFsVolumeHandle;
    use tempfile::TempDir;

    fn make_handler(dir: &TempDir) -> XpcHandler {
        let vol = Arc::new(LocalFsVolumeHandle::new(dir.path()));
        XpcHandler::new(vol)
    }

    #[tokio::test]
    async fn upload_and_list() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        let resp = h
            .dispatch(Request::Upload {
                path: "docs/readme.txt".to_string(),
                data: b"hello".to_vec(),
            })
            .await;
        assert!(matches!(resp, Response::FileId(_)));

        let resp = h
            .dispatch(Request::List {
                path: "docs".to_string(),
            })
            .await;
        let Response::Entries(entries) = resp else {
            panic!("expected Entries, got {resp:?}");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].file_id, "docs/readme.txt");
        assert_eq!(entries[0].name, "readme.txt");
        assert!(!entries[0].is_dir);
    }

    #[tokio::test]
    async fn upload_stat_download() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        h.dispatch(Request::Upload {
            path: "file.bin".to_string(),
            data: b"content".to_vec(),
        })
        .await;

        // Stat
        let resp = h
            .dispatch(Request::Stat {
                path: "file.bin".to_string(),
            })
            .await;
        let Response::Stat(meta) = resp else {
            panic!("expected Stat, got {resp:?}");
        };
        assert_eq!(meta.file_id, "file.bin");
        assert_eq!(meta.size, 7);

        // Download (full)
        let resp = h
            .dispatch(Request::Download {
                file_id: "file.bin".to_string(),
                offset: 0,
                length: 0,
            })
            .await;
        let Response::Data(data) = resp else {
            panic!("expected Data, got {resp:?}");
        };
        assert_eq!(data, b"content");
    }

    #[tokio::test]
    async fn delete_removes_entry() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        h.dispatch(Request::Upload {
            path: "todelete.txt".to_string(),
            data: b"bye".to_vec(),
        })
        .await;

        let resp = h
            .dispatch(Request::Delete {
                file_id: "todelete.txt".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Ok), "expected Ok, got {resp:?}");

        let resp = h
            .dispatch(Request::Stat {
                path: "todelete.txt".to_string(),
            })
            .await;
        assert!(
            matches!(resp, Response::Error(_)),
            "expected Error after delete, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn rename_moves_entry() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        h.dispatch(Request::Upload {
            path: "old.txt".to_string(),
            data: b"data".to_vec(),
        })
        .await;

        let resp = h
            .dispatch(Request::Rename {
                from: "old.txt".to_string(),
                to: "new.txt".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Ok), "expected Ok, got {resp:?}");

        // old should be gone
        let resp = h
            .dispatch(Request::Stat {
                path: "old.txt".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Error(_)), "old should be gone");

        // new should exist with correct content
        let resp = h
            .dispatch(Request::Download {
                file_id: "new.txt".to_string(),
                offset: 0,
                length: 0,
            })
            .await;
        let Response::Data(data) = resp else {
            panic!("expected Data, got {resp:?}");
        };
        assert_eq!(data, b"data");
    }

    #[tokio::test]
    async fn create_dir_appears_in_list() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        let resp = h
            .dispatch(Request::CreateDir {
                path: "mydir".to_string(),
            })
            .await;
        assert!(matches!(resp, Response::Ok), "expected Ok, got {resp:?}");

        let resp = h
            .dispatch(Request::List {
                path: "mydir".to_string(),
            })
            .await;
        let Response::Entries(entries) = resp else {
            panic!("expected Entries, got {resp:?}");
        };
        // The .keep sentinel file should be listed
        assert!(
            entries.iter().any(|e| e.file_id.contains(".keep")),
            "expected .keep sentinel in entries: {entries:?}"
        );
    }

    #[tokio::test]
    async fn download_offset_length() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        h.dispatch(Request::Upload {
            path: "hello.txt".to_string(),
            data: b"hello world".to_vec(),
        })
        .await;

        let resp = h
            .dispatch(Request::Download {
                file_id: "hello.txt".to_string(),
                offset: 6,
                length: 5,
            })
            .await;
        let Response::Data(data) = resp else {
            panic!("expected Data, got {resp:?}");
        };
        assert_eq!(data, b"world");
    }

    #[tokio::test]
    async fn sync_anchor_returns_nonzero_u64() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        let resp = h.dispatch(Request::SyncAnchor).await;
        let Response::Anchor(ts) = resp else {
            panic!("expected Anchor, got {resp:?}");
        };
        // Current unix timestamp should be well above zero
        assert!(ts > 0, "anchor timestamp should be nonzero");
    }

    #[tokio::test]
    async fn changes_returns_entries_after_upload() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        // Get an anchor before uploading
        let before = {
            let resp = h.dispatch(Request::SyncAnchor).await;
            let Response::Anchor(ts) = resp else {
                panic!("expected Anchor");
            };
            // Use ts - 1 so the newly uploaded file (same second) is included
            ts.saturating_sub(1)
        };

        h.dispatch(Request::Upload {
            path: "change.txt".to_string(),
            data: b"new content".to_vec(),
        })
        .await;

        let resp = h.dispatch(Request::Changes { since: before }).await;
        let Response::ChangeSet(changes) = resp else {
            panic!("expected ChangeSet, got {resp:?}");
        };
        assert!(
            !changes.is_empty(),
            "expected at least one change after upload"
        );
        assert!(
            changes.iter().any(|c| c.file_id == "change.txt"),
            "uploaded file should appear in changes"
        );
    }

    #[tokio::test]
    async fn stat_missing_returns_error() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        let resp = h
            .dispatch(Request::Stat {
                path: "ghost.txt".to_string(),
            })
            .await;
        assert!(
            matches!(resp, Response::Error(_)),
            "expected Error for missing file"
        );
    }

    #[tokio::test]
    async fn download_missing_returns_error() {
        let dir = TempDir::new().unwrap();
        let h = make_handler(&dir);

        let resp = h
            .dispatch(Request::Download {
                file_id: "nosuchfile.bin".to_string(),
                offset: 0,
                length: 0,
            })
            .await;
        assert!(
            matches!(resp, Response::Error(_)),
            "expected Error for missing download"
        );
    }
}
