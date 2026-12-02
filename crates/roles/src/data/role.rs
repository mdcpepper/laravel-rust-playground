//! Account roles and the permissions they grant.

use laravel::Enum;
use serde::{Deserialize, Serialize};

/// Roles that can be assigned independently to an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "varchar", rename_all = "snake_case")]
pub enum Role {
    /// A member of staff.
    Staff,

    /// May grant roles to other accounts and holds the directory listing permission.
    Manager,
}

/// Operations granted by an account's roles.
#[derive(Clone, Copy)]
pub(crate) enum Permission {
    /// Read the paginated user directory.
    ListUsers,
}

impl Role {
    /// Checks the permissions granted by this role.
    pub(crate) fn grants(self, permission: Permission) -> bool {
        matches!((self, permission), (Self::Manager, Permission::ListUsers))
    }
}
