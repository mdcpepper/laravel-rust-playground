//! Public JSON representation of a runtime role.

use serde::Serialize;

use crate::{RoleKey, data::RoleDefinition};

/// The policy fields exposed in the role catalog and the grantor's choices.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(
    description = "A role, the permissions it gives its holders and the roles they can assign.",
    example = RoleResource::example
)]
pub(crate) struct RoleResource {
    /// Stable key used in routes and assignments.
    key: RoleKey,

    /// Editable display name.
    name: String,

    /// Selected permission keys in lexical order.
    permissions: Vec<String>,

    /// Direct target keys in lexical order. Grantor choices include only active rules.
    grantable_roles: Vec<RoleKey>,
}

impl RoleResource {
    /// A role that can read the user directory, shared by the role catalog and assignment choices.
    pub(crate) fn example() -> Self {
        Self {
            key: RoleKey::new("auditor"),
            name: "Auditor".into(),
            permissions: vec!["users.list".into()],
            grantable_roles: Vec::new(),
        }
    }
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
