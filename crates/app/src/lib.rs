//! Laravel application for the JSON API.
//!
//! Start with [how authorization works](../roles/index.html) to see how
//! account grants and token scopes determine access. Then follow an
//! [invitation cancellation](users::CancelInvitation) from the verified
//! session or bearer token to the database write.
//!
//! The [permission catalog](roles::PermissionCatalog) lists the keys available
//! for role definitions. The [acting user](roles::ActingUser) example shows
//! which grants a request can exercise and how to check a permit in a transaction.
//! See the [account and invitation handlers](users::http::handlers) for the
//! routes that use those checks.
//!
//! Configure [PostgreSQL credentials](config#postgresql-credentials) for each process.
//! See the [console guide](console) to bootstrap or recover role management
//! and schedule invitation delivery.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod app;
pub mod config;
pub mod console;

pub mod seeders;

pub use app::{configure, create};
