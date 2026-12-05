//! Laravel application for the JSON API.
//!
//! Browse the [role and permission handlers](../roles/http/handlers/index.html)
//! and [account and invitation handlers](../users/http/handlers/index.html)
//! in the workspace documentation.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod app;
pub mod config;
mod console;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
pub mod testing;

pub use app::{configure, create};
