//! Tells Cargo to rebuild the embedded migrations when their directory changes.

/// Registers the users migration directory as an input to the build.
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}
