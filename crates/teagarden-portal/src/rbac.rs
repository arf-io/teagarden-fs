/// Role-Based Access Control for the teagarden portal.
///
/// Defines the four roles available to portal users and the set of
/// permissions each role grants. Use [`role_has_permission`] to check
/// whether a given role is allowed to perform an action.
use serde::{Deserialize, Serialize};

/// The four user roles in the teagarden portal.
///
/// Roles are ordered from least to most privileged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Unauthenticated visitor. Can only access public share links.
    Public,
    /// Authenticated user with read-only access.
    Viewer,
    /// Authenticated user who can read and write files.
    Editor,
    /// Full administrative access.
    Admin,
}

/// Fine-grained permissions that can be granted to a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// Browse and download files.
    Read,
    /// Upload and overwrite files.
    Write,
    /// Delete files and directories.
    Delete,
    /// Create share links.
    Share,
    /// Access the admin panel and manage users.
    Admin,
}

/// Returns `true` when `role` is granted `permission`.
///
/// # Examples
///
/// ```
/// use teagarden_portal::rbac::{Role, Permission, role_has_permission};
///
/// assert!(role_has_permission(Role::Admin, Permission::Admin));
/// assert!(role_has_permission(Role::Editor, Permission::Write));
/// assert!(!role_has_permission(Role::Viewer, Permission::Write));
/// assert!(!role_has_permission(Role::Public, Permission::Read));
/// ```
pub fn role_has_permission(role: Role, permission: Permission) -> bool {
    match role {
        Role::Public => false,
        Role::Viewer => matches!(permission, Permission::Read),
        Role::Editor => matches!(
            permission,
            Permission::Read | Permission::Write | Permission::Delete | Permission::Share
        ),
        Role::Admin => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_has_no_permissions() {
        for perm in [
            Permission::Read,
            Permission::Write,
            Permission::Delete,
            Permission::Share,
            Permission::Admin,
        ] {
            assert!(!role_has_permission(Role::Public, perm));
        }
    }

    #[test]
    fn viewer_can_only_read() {
        assert!(role_has_permission(Role::Viewer, Permission::Read));
        assert!(!role_has_permission(Role::Viewer, Permission::Write));
        assert!(!role_has_permission(Role::Viewer, Permission::Delete));
        assert!(!role_has_permission(Role::Viewer, Permission::Share));
        assert!(!role_has_permission(Role::Viewer, Permission::Admin));
    }

    #[test]
    fn editor_can_read_write_delete_share_but_not_admin() {
        assert!(role_has_permission(Role::Editor, Permission::Read));
        assert!(role_has_permission(Role::Editor, Permission::Write));
        assert!(role_has_permission(Role::Editor, Permission::Delete));
        assert!(role_has_permission(Role::Editor, Permission::Share));
        assert!(!role_has_permission(Role::Editor, Permission::Admin));
    }

    #[test]
    fn admin_has_all_permissions() {
        for perm in [
            Permission::Read,
            Permission::Write,
            Permission::Delete,
            Permission::Share,
            Permission::Admin,
        ] {
            assert!(role_has_permission(Role::Admin, perm));
        }
    }

    #[test]
    fn roles_are_ordered() {
        assert!(Role::Admin > Role::Editor);
        assert!(Role::Editor > Role::Viewer);
        assert!(Role::Viewer > Role::Public);
    }
}
