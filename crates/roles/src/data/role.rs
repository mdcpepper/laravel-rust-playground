//! Account roles and the permissions they grant.

use laravel::str::Ulid;
use serde::{Deserialize, Serialize};
use strum::VariantArray;

use crate::UserPermissions;

/// The key identifying a role in the database catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, laravel::Newtype, sqlx::Type)]
#[serde(transparent)]
#[sqlx(transparent)]
pub struct RoleKey(String);

impl RoleKey {
    /// Creates a key to look up in the catalog.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Borrows the stored key.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Operations that can be granted to a role in the permission catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::VariantArray)]
pub enum Permission {
    /// List users one page at a time.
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
    pub fn has_permission(actor: &UserPermissions, permission: Permission) -> bool {
        actor.has(permission)
    }

    /// An actor with `roles.grant` can assign roles to another account.
    pub fn grant(actor: &UserPermissions, recipient: Ulid) -> bool {
        actor.has(Permission::GrantRoles) && actor.id != recipient
    }
}
