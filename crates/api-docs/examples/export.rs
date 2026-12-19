//! Exports the Stoplight reference and its `OpenAPI` document for static hosting.

use std::{env, error::Error, fs, path::PathBuf};

use laravel::config::session::Session;

/// Writes both files to the supplied directory using the default session cookie.
fn main() -> Result<(), Box<dyn Error>> {
    let output = PathBuf::from(env::args_os().nth(1).ok_or("missing output directory")?);
    let document = api_docs::document(&Session::default().cookie);
    let html = include_str!("../src/docs.html").replace("/api/docs/openapi.json", "./openapi.json");

    fs::create_dir_all(&output)?;
    fs::write(output.join("openapi.json"), document.to_json()?)?;
    fs::write(output.join("index.html"), html)?;

    Ok(())
}
