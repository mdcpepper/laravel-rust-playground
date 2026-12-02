//! Command-line entry point for the HTTP application.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

use std::path::Path;
use std::process::ExitCode;

/// Allocator for the short-lived allocations made by concurrent HTTP requests.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Runs the application with the HTTP crate as its working directory when launched from the workspace.
///
/// # Errors
///
/// Returns an I/O error if the process cannot change to the HTTP crate's directory.
fn main() -> std::io::Result<ExitCode> {
    // Cargo keeps the caller's working directory, while Laravel loads .env and assets from it.
    let app_dir = Path::new("crates/http-json-api");
    if app_dir.join("Cargo.toml").is_file() {
        std::env::set_current_dir(app_dir)?;
    }

    Ok(app::configure().run())
}
