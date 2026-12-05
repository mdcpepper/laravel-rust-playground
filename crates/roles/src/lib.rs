//! Runtime role definitions, assignments and authorization based on the signed-in account's roles.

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
