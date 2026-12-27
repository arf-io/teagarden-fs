use std::path::Path;

use crate::service::session::SessionManager;

/// Aggregates cache stats from open sessions.
pub struct CacheService;

/// Aggregated cache statistics.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AggregatedCacheStats {
    /// Number of cached block files across open sessions.
    pub total_entries: usize,
    /// Total size in bytes of those files.
    pub total_size_bytes: u64,
    /// Number of currently open volume sessions.
    pub open_sessions: usize,
}

impl CacheService {
    /// Gather cache stats from all open volume sessions.
    ///
    /// The numbers are measured: each open session's on-disk block cache
    /// (`<volume dir>/cache`) is walked and every regular file counted with
    /// its length. Symlinks are not followed. A session whose cache directory
    /// is missing or unreadable contributes nothing.
    pub async fn aggregate_stats(sessions: &SessionManager) -> AggregatedCacheStats {
        let open = sessions.list_open().await;
        let mut cache_dirs = Vec::new();
        for volume_id in &open {
            if let Ok(session) = sessions.get(volume_id).await {
                cache_dirs.push(session.volume_dir.join("cache"));
            }
        }
        let (total_entries, total_size_bytes) = tokio::task::spawn_blocking(move || {
            cache_dirs
                .iter()
                .map(|d| walk(d))
                .fold((0usize, 0u64), |(n, b), (dn, db)| (n + dn, b + db))
        })
        .await
        .unwrap_or((0, 0));
        AggregatedCacheStats {
            total_entries,
            total_size_bytes,
            open_sessions: open.len(),
        }
    }
}

/// (regular files, bytes) under `dir`, without following symlinks.
fn walk(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            let (f, b) = walk(&entry.path());
            files += f;
            bytes += b;
        } else if kind.is_file() {
            files += 1;
            bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
        }
    }
    (files, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::session::tests::seed_db;
    use teagarden_core::volume::manager;
    use tempfile::TempDir;

    #[tokio::test]
    async fn empty_stats_with_no_sessions() {
        let dir = TempDir::new().unwrap();
        let mgr = SessionManager::new(dir.path().to_path_buf());
        let stats = CacheService::aggregate_stats(&mgr).await;
        assert_eq!(stats.open_sessions, 0);
        assert_eq!(stats.total_entries, 0);
        assert_eq!(stats.total_size_bytes, 0);
    }

    #[tokio::test]
    async fn counts_the_files_in_an_open_sessions_cache() {
        let dir = TempDir::new().unwrap();
        let created =
            manager::create_volume(Some("cached"), b"password123", dir.path(), 0, 0, 0, None)
                .unwrap();
        let vid = created.config.volume_id.to_string();
        seed_db(dir.path(), &vid, "password123");
        let mgr = SessionManager::new(dir.path().to_path_buf());
        let session = mgr.open(&vid, "password123").await.unwrap();

        let cache = session.volume_dir.join("cache");
        std::fs::create_dir_all(cache.join("ab")).unwrap();
        std::fs::write(cache.join("block-1"), vec![0u8; 1000]).unwrap();
        std::fs::write(cache.join("ab").join("block-2"), vec![0u8; 24]).unwrap();

        let stats = CacheService::aggregate_stats(&mgr).await;
        assert_eq!(stats.open_sessions, 1);
        assert_eq!(stats.total_entries, 2);
        assert_eq!(stats.total_size_bytes, 1024);

        // Closing the session stops counting its cache.
        mgr.close(&vid).await.unwrap();
        let stats = CacheService::aggregate_stats(&mgr).await;
        assert_eq!((stats.open_sessions, stats.total_entries), (0, 0));
    }
}
