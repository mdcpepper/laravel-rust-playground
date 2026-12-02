//! Tracks schema and migration files embedded in the application.

/// Registers both database directories as inputs to the build.
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=database/schema");
}
