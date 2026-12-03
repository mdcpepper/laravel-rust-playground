//! Account roles and the permissions they grant.

use laravel::{Enum, str::Ulid};
use serde::{Deserialize, Serialize};
use strum::VariantArray;

use crate::AccountPermissions;

/// Roles that can be assigned independently to an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "varchar", rename_all = "snake_case")]
pub enum Role {
    /// A member of staff, granted directory access at cutover.
    Staff,

    /// May grant roles to other accounts.
    Manager,
}

/// Operations that can be granted to a role in the permission catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::VariantArray)]
pub enum Permission {
    /// Read the paginated user directory.
    ListUsers,

    /// Assign roles to another account.
    GrantRoles,
}

impl Permission {
    /// The stable key used by the database catalog.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::ListUsers => "users.list",
            Self::GrantRoles => "roles.grant",
        }
    }

    /// Decodes a catalog key, rejecting permissions unknown to this build.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|permission| permission.key() == key)
    }
}

/// Policies governing assignment of roles to accounts.
#[derive(Debug)]
pub struct RolePolicy;

#[laravel::auth::policy]
impl RolePolicy {
    /// Checks a typed permission against the actor's resolved permissions.
    pub fn has_permission(actor: &AccountPermissions, permission: Permission) -> bool {
        actor.has(permission)
    }

    /// An actor with `roles.grant` can assign roles to another account.
    pub fn grant(actor: &AccountPermissions, recipient: Ulid) -> bool {
        actor.has(Permission::GrantRoles) && actor.id != recipient
    }
}
