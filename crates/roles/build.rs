//! Tracks the roles crate's database files.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

/// Rebuilds when a migration or a role query changes.
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=database/queries");
    println!("cargo::rerun-if-changed=../users/database/migrations");
}
