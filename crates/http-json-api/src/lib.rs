//! Laravel application for the web frontend and JSON API.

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
