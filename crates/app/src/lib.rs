//! Laravel application for the JSON API.
//!
//! Start with [how authorization works](../roles/index.html) to see how
//! account grants and token scopes determine access. Then follow an
//! [invitation cancellation](users::CancelInvitation) from the verified
//! session or bearer token to the database write.
//!
//! Browse the [role and permission handlers](../roles/http/handlers/index.html)
//! and [account and invitation handlers](../users/http/handlers/index.html)
//! in the workspace documentation.
//!
//! See the [console guide](console) to bootstrap or recover role management
//! and schedule invitation delivery.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod app;
pub mod config;
pub mod console;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
pub mod testing;

pub use app::{configure, create};
