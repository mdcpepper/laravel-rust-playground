//! Account roles and the permissions they grant.

use laravel::str::Ulid;
use serde::{Deserialize, Serialize};

use crate::{GrantRoles, Permission, UserPermissions};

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
        actor.has(GrantRoles::PERMISSION) && actor.id != recipient
    }
}
