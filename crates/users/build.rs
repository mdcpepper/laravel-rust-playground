//! Tracks the users crate's database files.

/// Rebuilds when a migration or a directory query changes.
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=database/queries");
}
