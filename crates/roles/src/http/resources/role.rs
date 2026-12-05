//! Public JSON representation of a runtime role.

use serde::Serialize;

use crate::{RoleKey, data::RoleDefinition};

/// The policy fields exposed to a role manager.
#[derive(Debug, Serialize)]
pub(crate) struct RoleResource {
    /// Stable key used in routes and assignments.
    key: RoleKey,

    /// Editable display name.
    name: String,

    /// Selected permission keys in lexical order.
    permissions: Vec<String>,

    /// Direct target keys in lexical order.
    grantable_roles: Vec<RoleKey>,
}

impl From<RoleDefinition> for RoleResource {
    fn from(role: RoleDefinition) -> Self {
        Self {
            key: role.key,
            name: role.name,
            permissions: role.permissions,
            grantable_roles: role.grantable_roles,
        }
    }
}
