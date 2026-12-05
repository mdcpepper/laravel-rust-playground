//! Runtime roles and authorization by permission key.
//!
//! Installed packages declare the [permission catalog](PermissionCatalog).
//! A fresh installation has no roles or assignments. An account's effective
//! permissions are the union of the keys on its assigned roles.
//!
//! [Managing definitions](ManageRoles) and [assigning roles](GrantRoles)
//! require separate permissions. A role's display name has no effect on either check.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
mod permit;
mod provider;
mod repository;
mod service;
#[cfg(test)]
mod testing;

pub use data::{EditRole, GrantRoles, ManageRoles, Permission, PermissionCatalog, RoleGrantData, RoleKey, RolePolicy};
pub use http::authorized::Authorized;
pub use permit::{ActingUser, Permit, Policy, UserPermissions};
pub use provider::RolesServiceProvider;
pub use service::RolesService;
