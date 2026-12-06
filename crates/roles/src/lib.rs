//! Runtime roles and authorization by permission key.
//!
//! Installed packages declare the [permission catalog](PermissionCatalog).
//! A fresh installation has no roles or assignments. An account's effective
//! permissions are the union of the keys on its assigned roles.
//!
//! [Managing definitions](ManageRoles) and [assigning roles](GrantRoles)
//! require separate permissions. A role's display name has no effect on either check.
//! Grantors can list their eligible choices at `GET /api/roles/grantable`.
//! Managers can inspect the entire policy at `GET /api/roles` and [revoke an assignment](RevokeRole)
//! at `DELETE /api/users/{user}/roles/{role}`.
//!
//! ## Authorizing a service call
//!
//! A session identifies the actor. To decide whether that actor may assign a
//! role, the grant policy checks both the actor's permissions and the proposed
//! recipient. The actor must hold one role with both `roles.grant` and a
//! direct grant rule for the requested key. An explicit self-rule allows
//! assigning that role to another account. Direct self-grants are forbidden.
//!
//! Follow the [permit guide](Permit) to carry that decision from a request
//! into a transaction. See [`Policy`] for how a domain package defines an
//! action, its input and the value a successful check approves. For
//! examples in the API, see how the users package [lists an approved
//! page](../users/struct.ListUsers.html) and [issues an invitation](../users/invitations/struct.InviteUsers.html).

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
mod http;
mod permit;
mod provider;
mod repository;
mod service;
#[cfg(test)]
mod testing;

pub use data::{
    EditRole, GrantRecipient, GrantRoles, ManageRoles, Permission, PermissionCatalog, RevokeRole, RoleGrantData,
    RoleKey, RolePolicy,
};
pub use http::authorized::Authorized;
pub use permit::{ActingUser, Permit, Policy, UserPermissions};
pub use provider::RolesServiceProvider;
pub use service::RolesService;
