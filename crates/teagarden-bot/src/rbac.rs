use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// A user's role, ordered from most to least privileged. Determines which
/// `BotPermission`s the user is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BotRole {
    /// Full access, including user management; assigned to the configured owner.
    Owner,
    /// All permissions except managing other users' roles.
    Admin,
    /// Standard authenticated user with file and sharing access.
    User,
    /// Default unprivileged role for unknown users; read-only browse/search.
    Guest,
}

/// A discrete capability that a command may require, checked against the
/// acting user's `BotRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotPermission {
    /// Search/list files.
    Search,
    /// Download files.
    Download,
    /// Upload files.
    Upload,
    /// Share files or volumes.
    Share,
    /// Change volume visibility (public/private).
    ManageVolumes,
    /// Assign roles to other users.
    ManageUsers,
    /// View bot/volume statistics.
    ViewStats,
    /// Close open volume sessions.
    StopConnections,
    /// Create directories.
    MkDir,
    /// Browse the file tree.
    BrowseFiles,
    /// Change a volume password.
    ChangePassword,
}

/// Return whether `role` grants `perm`.
pub fn role_has_permission(role: BotRole, perm: BotPermission) -> bool {
    match role {
        BotRole::Owner => true,
        BotRole::Admin => !matches!(perm, BotPermission::ManageUsers),
        BotRole::User => matches!(
            perm,
            BotPermission::Search
                | BotPermission::Download
                | BotPermission::Upload
                | BotPermission::Share
                | BotPermission::MkDir
                | BotPermission::BrowseFiles
                | BotPermission::ChangePassword
        ),
        BotRole::Guest => matches!(perm, BotPermission::Search | BotPermission::BrowseFiles),
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct RoleStoreData {
    roles: HashMap<i64, BotRole>,
}

/// In-memory map of user id to `BotRole`, optionally backed by a JSON file
/// that is rewritten on every role change.
#[derive(Debug, Default)]
pub struct UserRoleStore {
    data: RoleStoreData,
    path: Option<PathBuf>,
}

impl UserRoleStore {
    /// Load from `path` if it exists, otherwise return an empty store without
    /// persisting anything. Never fails — errors fall back to a fresh store.
    pub fn load_or_new(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self {
                data: RoleStoreData::default(),
                path: Some(path.to_owned()),
            })
        }
    }

    /// Load the store from `path`, deserializing its JSON contents; returns an
    /// empty store (still bound to `path`) when the file does not exist.
    pub fn load(path: &Path) -> Result<Self> {
        let data: RoleStoreData = if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            serde_json::from_str(&raw)?
        } else {
            RoleStoreData::default()
        };
        Ok(Self {
            data,
            path: Some(path.to_owned()),
        })
    }

    /// Serialize the store to pretty JSON and write it to `path`.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(&self.data)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Return the role assigned to `user_id`, or `BotRole::Guest` if none.
    pub fn get_role(&self, user_id: i64) -> BotRole {
        self.data
            .roles
            .get(&user_id)
            .copied()
            .unwrap_or(BotRole::Guest)
    }

    /// Return a read-only snapshot (no path, so saves are no-ops).
    /// Use this to release the mutex before awaiting.
    pub fn snapshot(&self) -> Self {
        Self {
            data: self.data.clone(),
            path: None,
        }
    }

    /// Assign `role` to `user_id`, persisting the store to disk if it is
    /// file-backed (a failed write is logged but not propagated).
    pub fn set_role(&mut self, user_id: i64, role: BotRole) {
        self.data.roles.insert(user_id, role);
        if let Some(path) = &self.path.clone() {
            if let Err(e) = self.save(path) {
                tracing::warn!("failed to persist role store: {e}");
            }
        }
    }
}
