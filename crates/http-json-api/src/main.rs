use std::path::Path;
use std::process::ExitCode;

// mimalloc handles a server's many small, short-lived allocations across threads faster than the system allocator...
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> std::io::Result<ExitCode> {
    // Cargo keeps the caller's working directory, while Laravel loads .env and assets from it.
    let app_dir = Path::new("crates/http-json-api");
    if app_dir.join("Cargo.toml").is_file() {
        std::env::set_current_dir(app_dir)?;
    }

    Ok(app::configure().run())
}
