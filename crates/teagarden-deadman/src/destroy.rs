use std::path::Path;
use std::sync::Arc;

use teagarden_telegram::client::BlockTransport;

use crate::config::{DestructionConfig, DestructionPhase};
use crate::error::{DeadmanError, Result};

/// Tracks destruction progress.
#[derive(Debug, Clone)]
pub struct DestructionProgress {
    /// Total number of phases in the destruction sequence.
    pub total_phases: usize,
    /// Number of phases completed so far.
    pub completed_phases: usize,
    /// Name of the phase currently executing, if any.
    pub current_phase: Option<String>,
    /// Error messages collected from phases that failed.
    pub errors: Vec<String>,
}

/// Options for the destruction executor.
#[derive(Default)]
pub struct DestructionOptions {
    /// Whether to allow custom shell command execution.
    /// Default: false (custom commands are rejected with a security warning).
    pub allow_custom_commands: bool,
    /// Connected Telegram transport for the `DeleteTelegramMessages` phase.
    /// If `None`, the selected phase fails closed.
    pub transport: Option<Arc<dyn BlockTransport>>,
    /// Telegram message IDs to delete during the `DeleteTelegramMessages` phase.
    /// Typically populated from the volume's block store at destruction time.
    pub message_ids: Vec<i64>,
    /// Callback invoked during the `WipeKeys` phase to zero out live key material.
    /// A selected key-wipe phase fails closed when this is absent.
    /// Called once; taken out of the `Option` before invocation so it cannot run twice.
    pub key_wipe_fn: Option<Box<dyn FnOnce() -> Result<()> + Send>>,
}

/// Executes the destruction sequence.
pub struct DestructionExecutor;

impl DestructionExecutor {
    /// Execute the full destruction sequence.
    ///
    /// Custom commands require `options.allow_custom_commands` to be set.
    /// Without this flag, `CustomCommand` phases are skipped with a security error.
    pub async fn execute(
        config: &DestructionConfig,
        db_path: Option<&Path>,
        cache_dir: Option<&Path>,
    ) -> DestructionProgress {
        Self::execute_with_options(
            config,
            db_path,
            cache_dir,
            &mut DestructionOptions::default(),
        )
        .await
    }

    /// Execute the full destruction sequence with explicit options.
    pub async fn execute_with_options(
        config: &DestructionConfig,
        db_path: Option<&Path>,
        cache_dir: Option<&Path>,
        options: &mut DestructionOptions,
    ) -> DestructionProgress {
        let mut progress = DestructionProgress {
            total_phases: config.phases.len(),
            completed_phases: 0,
            current_phase: None,
            errors: Vec::new(),
        };

        for phase in &config.phases {
            let phase_name = format!("{:?}", phase);
            progress.current_phase = Some(phase_name.clone());
            tracing::warn!(phase = %phase_name, "executing destruction phase");

            let result = match phase {
                DestructionPhase::WipeKeys => {
                    if config.wipe_key_hierarchy {
                        if let Some(f) = options.key_wipe_fn.take() {
                            f()
                        } else {
                            Err(DeadmanError::Destruction(
                                "WipeKeys selected but no live-key wipe callback was provided"
                                    .into(),
                            ))
                        }
                    } else {
                        Err(DeadmanError::Destruction(
                            "WipeKeys phase is present but wipe_key_hierarchy is disabled".into(),
                        ))
                    }
                }
                DestructionPhase::ShredDatabase => {
                    if config.shred_metadata_db {
                        if let Some(path) = db_path {
                            Self::shred_file(path, config.shred_passes).await
                        } else {
                            Err(DeadmanError::Destruction(
                                "ShredDatabase selected but no database path was provided".into(),
                            ))
                        }
                    } else {
                        Err(DeadmanError::Destruction(
                            "ShredDatabase phase is present but shred_metadata_db is disabled"
                                .into(),
                        ))
                    }
                }
                DestructionPhase::WipeCache => {
                    if config.wipe_cache {
                        if let Some(dir) = cache_dir {
                            Self::wipe_directory(dir).await
                        } else {
                            Err(DeadmanError::Destruction(
                                "WipeCache selected but no cache directory was provided".into(),
                            ))
                        }
                    } else {
                        Err(DeadmanError::Destruction(
                            "WipeCache phase is present but wipe_cache is disabled".into(),
                        ))
                    }
                }
                DestructionPhase::DeleteTelegramMessages => {
                    if config.delete_telegram_messages {
                        if options.message_ids.is_empty() {
                            Err(DeadmanError::Destruction(
                                "DeleteTelegramMessages selected but no verified message inventory was provided"
                                    .into(),
                            ))
                        } else if let Some(transport) = &options.transport {
                            tracing::warn!(
                                count = options.message_ids.len(),
                                "deleting Telegram messages"
                            );
                            transport
                                .delete_messages(&options.message_ids)
                                .await
                                .map_err(|e| {
                                    DeadmanError::Destruction(format!("Telegram delete: {e}"))
                                })
                        } else {
                            Err(DeadmanError::Destruction(
                                "DeleteTelegramMessages selected but no Telegram transport was provided"
                                    .into(),
                            ))
                        }
                    } else {
                        Err(DeadmanError::Destruction(
                            "DeleteTelegramMessages phase is present but delete_telegram_messages is disabled"
                                .into(),
                        ))
                    }
                }
                DestructionPhase::CustomCommand { command } => {
                    if options.allow_custom_commands {
                        Self::execute_command(command).await
                    } else {
                        Err(DeadmanError::CustomCommandDenied(format!(
                            "custom command execution denied (command: '{}...'). \
                             Use --allow-custom-commands to enable",
                            &command[..command.len().min(40)]
                        )))
                    }
                }
            };

            match result {
                Ok(()) => {
                    progress.completed_phases += 1;
                    tracing::info!(phase = %phase_name, "destruction phase complete");
                }
                Err(e) => {
                    progress.errors.push(format!("{phase_name}: {e}"));
                    tracing::error!(phase = %phase_name, error = %e, "destruction phase failed");
                    // Continue with remaining phases even on error
                }
            }
        }

        progress.current_phase = None;
        progress
    }

    /// Overwrite a file with random data multiple times, then delete.
    async fn shred_file(path: &Path, passes: u32) -> Result<()> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(DeadmanError::Destruction(format!(
                    "refusing to shred symlink {}",
                    path.display()
                )))
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(DeadmanError::Destruction(format!(
                    "stat {}: {error}",
                    path.display()
                )))
            }
        }

        if let Some(fs_type) = detect_unreliable_fs(path) {
            tracing::warn!(
                path = %path.display(),
                filesystem = %fs_type,
                "shred_file: filesystem does not guarantee overwrite will erase old data \
                 (CoW/SSD/journal may retain copies). Proceeding, but primary security \
                 guarantee is encryption — ensure keys are wiped first."
            );
        }

        let size = std::fs::metadata(path)
            .map_err(|e| DeadmanError::Destruction(format!("stat {}: {e}", path.display())))?
            .len();
        let size = usize::try_from(size).map_err(|_| {
            DeadmanError::Destruction(format!("file {} is too large to shred", path.display()))
        })?;

        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| DeadmanError::Destruction(format!("open {}: {e}", path.display())))?;
        for pass in 0..passes.max(1) {
            let mut pattern = vec![0u8; size];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut pattern);
            file.seek(SeekFrom::Start(0)).map_err(|e| {
                DeadmanError::Destruction(format!("seek before overwrite pass {pass}: {e}"))
            })?;
            file.write_all(&pattern)
                .map_err(|e| DeadmanError::Destruction(format!("overwrite pass {pass}: {e}")))?;
            file.flush()
                .map_err(|e| DeadmanError::Destruction(format!("flush pass {pass}: {e}")))?;
            file.sync_all()
                .map_err(|e| DeadmanError::Destruction(format!("sync pass {pass}: {e}")))?;
        }
        drop(file);

        // Final deletion
        std::fs::remove_file(path)
            .map_err(|e| DeadmanError::Destruction(format!("delete: {e}")))?;
        sync_parent_directory(path)?;
        verify_absent(path)?;

        tracing::info!(path = %path.display(), passes, "file shredded");
        Ok(())
    }

    /// Recursively wipe a directory.
    async fn wipe_directory(dir: &Path) -> Result<()> {
        match std::fs::symlink_metadata(dir) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(DeadmanError::Destruction(format!(
                    "cache path {} is not a directory",
                    dir.display()
                )))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(DeadmanError::Destruction(format!(
                    "stat {}: {error}",
                    dir.display()
                )))
            }
        }

        // First overwrite all files
        for entry in std::fs::read_dir(dir)
            .map_err(|e| DeadmanError::Destruction(format!("readdir: {e}")))?
        {
            let entry = entry.map_err(|e| DeadmanError::Destruction(format!("dir entry: {e}")))?;
            let path = entry.path();
            if entry
                .file_type()
                .map_err(|e| DeadmanError::Destruction(format!("file type: {e}")))?
                .is_dir()
            {
                Box::pin(Self::wipe_directory(&path)).await?;
            } else {
                // Quick single-pass overwrite for cache files
                Self::shred_file(&path, 1).await?;
            }
        }

        // Remove the directory
        std::fs::remove_dir_all(dir)
            .map_err(|e| DeadmanError::Destruction(format!("rmdir: {e}")))?;
        sync_parent_directory(dir)?;
        verify_absent(dir)?;

        tracing::info!(dir = %dir.display(), "directory wiped");
        Ok(())
    }

    /// Execute a custom cleanup command.
    async fn execute_command(command: &str) -> Result<()> {
        let output = tokio::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .output()
            .await
            .map_err(|e| DeadmanError::Destruction(format!("exec {command}: {e}")))?;

        if !output.status.success() {
            return Err(DeadmanError::Destruction(format!(
                "command failed with exit code {}",
                output.status.code().unwrap_or(-1)
            )));
        }

        Ok(())
    }
}

fn verify_absent(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(DeadmanError::Destruction(format!(
            "postcondition failed: {} still exists",
            path.display()
        ))),
        Err(error) => Err(DeadmanError::Destruction(format!(
            "postcondition check for {} failed: {error}",
            path.display()
        ))),
    }
}

fn sync_parent_directory(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or_else(|| {
        DeadmanError::Destruction(format!(
            "cannot determine parent directory of {}",
            path.display()
        ))
    })?;
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| {
            DeadmanError::Destruction(format!("sync parent directory {}: {e}", parent.display()))
        })
}

/// Detect if a path is on a filesystem where byte-level overwrite is unreliable.
/// Returns the filesystem type name if problematic, None if likely safe.
#[cfg(target_os = "linux")]
fn detect_unreliable_fs(path: &Path) -> Option<String> {
    use std::ffi::CString;
    let path_cstr = CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::statfs(path_cstr.as_ptr(), &mut stat) };
    if ret != 0 {
        return None;
    }
    // Magic numbers from linux/magic.h
    const BTRFS_SUPER_MAGIC: i64 = 0x9123683E;
    const ZFS_SUPER_MAGIC: i64 = 0x2FC12FC1;
    const TMPFS_MAGIC: i64 = 0x01021994;
    const OVERLAYFS_MAGIC: i64 = 0x794C7630;
    const ECRYPTFS_SUPER_MAGIC: i64 = 0xF15F;
    let magic = stat.f_type as i64;
    match magic {
        BTRFS_SUPER_MAGIC => Some("btrfs".into()),
        ZFS_SUPER_MAGIC => Some("zfs".into()),
        TMPFS_MAGIC => Some("tmpfs".into()),
        OVERLAYFS_MAGIC => Some("overlayfs".into()),
        ECRYPTFS_SUPER_MAGIC => Some("ecryptfs".into()),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_unreliable_fs(_path: &Path) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DestructionConfig;

    #[tokio::test]
    async fn shred_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("secret.db");
        std::fs::write(&path, b"sensitive data here").unwrap();

        DestructionExecutor::shred_file(&path, 3).await.unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn wipe_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        let sub = dir.path().join("subdir");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("file1"), b"data1").unwrap();
        std::fs::write(sub.join("file2"), b"data2").unwrap();

        DestructionExecutor::wipe_directory(&sub).await.unwrap();
        assert!(!sub.exists());
    }

    #[tokio::test]
    async fn full_destruction_sequence() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("meta.db");
        let cache_dir = dir.path().join("cache");

        std::fs::write(&db_path, b"database content").unwrap();
        std::fs::create_dir(&cache_dir).unwrap();
        std::fs::write(cache_dir.join("block1"), b"cached block").unwrap();

        let config = DestructionConfig {
            phases: vec![
                DestructionPhase::WipeKeys,
                DestructionPhase::ShredDatabase,
                DestructionPhase::WipeCache,
            ],
            delete_telegram_messages: false,
            shred_metadata_db: true,
            shred_passes: 2,
            wipe_key_hierarchy: true,
            wipe_cache: true,
        };

        let key_wiped = Arc::new(AtomicBool::new(false));
        let key_wiped_in_callback = Arc::clone(&key_wiped);
        let mut options = DestructionOptions {
            key_wipe_fn: Some(Box::new(move || {
                key_wiped_in_callback.store(true, Ordering::SeqCst);
                Ok(())
            })),
            ..Default::default()
        };
        let progress = DestructionExecutor::execute_with_options(
            &config,
            Some(&db_path),
            Some(&cache_dir),
            &mut options,
        )
        .await;

        assert_eq!(progress.total_phases, 3);
        assert_eq!(progress.completed_phases, 3);
        assert!(progress.errors.is_empty());
        assert!(key_wiped.load(Ordering::SeqCst));
        assert!(!db_path.exists());
        assert!(!cache_dir.exists());
    }

    #[tokio::test]
    async fn selected_phases_without_targets_fail_closed() {
        let config = DestructionConfig::default();
        let progress = DestructionExecutor::execute(&config, None, None).await;

        assert_eq!(progress.total_phases, 4);
        assert_eq!(progress.completed_phases, 0);
        assert_eq!(progress.errors.len(), 4);
        assert!(progress.errors.iter().any(|e| e.contains("no live-key")));
        assert!(progress.errors.iter().any(|e| e.contains("no database")));
        assert!(progress.errors.iter().any(|e| e.contains("no cache")));
        assert!(progress
            .errors
            .iter()
            .any(|e| e.contains("no verified message inventory")));
    }

    #[tokio::test]
    async fn shred_nonexistent_file() {
        let path = Path::new("/tmp/nonexistent_deadman_test_file");
        // Should be a no-op, not an error
        DestructionExecutor::shred_file(path, 3).await.unwrap();
    }

    #[tokio::test]
    async fn custom_command_phase_allowed() {
        let dir = tempfile::TempDir::new().unwrap();
        let marker = dir.path().join("marker");
        std::fs::write(&marker, b"exists").unwrap();

        let config = DestructionConfig {
            phases: vec![DestructionPhase::CustomCommand {
                command: format!("rm {}", marker.display()),
            }],
            delete_telegram_messages: false,
            shred_metadata_db: false,
            shred_passes: 1,
            wipe_key_hierarchy: false,
            wipe_cache: false,
        };

        let mut options = DestructionOptions {
            allow_custom_commands: true,
            transport: None,
            message_ids: Vec::new(),
            key_wipe_fn: None,
        };
        let progress =
            DestructionExecutor::execute_with_options(&config, None, None, &mut options).await;
        assert_eq!(progress.completed_phases, 1);
        assert!(progress.errors.is_empty());
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn injected_key_wipe_failure_is_not_counted_as_complete() {
        let config = DestructionConfig {
            phases: vec![DestructionPhase::WipeKeys],
            delete_telegram_messages: false,
            shred_metadata_db: false,
            shred_passes: 1,
            wipe_key_hierarchy: true,
            wipe_cache: false,
        };
        let mut options = DestructionOptions {
            key_wipe_fn: Some(Box::new(|| {
                Err(DeadmanError::Destruction("injected wipe failure".into()))
            })),
            ..Default::default()
        };

        let progress =
            DestructionExecutor::execute_with_options(&config, None, None, &mut options).await;
        assert_eq!(progress.completed_phases, 0);
        assert_eq!(progress.errors.len(), 1);
        assert!(progress.errors[0].contains("injected wipe failure"));
    }

    #[tokio::test]
    async fn custom_command_denied_by_default() {
        let config = DestructionConfig {
            phases: vec![DestructionPhase::CustomCommand {
                command: "echo hello".to_string(),
            }],
            delete_telegram_messages: false,
            shred_metadata_db: false,
            shred_passes: 1,
            wipe_key_hierarchy: false,
            wipe_cache: false,
        };

        let progress = DestructionExecutor::execute(&config, None, None).await;
        assert_eq!(progress.completed_phases, 0);
        assert_eq!(progress.errors.len(), 1);
        assert!(progress.errors[0].contains("custom command execution denied"));
    }
}
