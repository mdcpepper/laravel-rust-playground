//! Laravel application for the web frontend and JSON API.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod app;
pub mod config;
mod console;
pub mod events;
pub mod http;
pub mod listeners;
pub mod routes;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
pub mod testing;

pub use app::{configure, create};
