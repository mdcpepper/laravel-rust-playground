//! Tracks the roles crate's database files.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

/// Declares the sibling privacy check and tracks migrations and role queries.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(permit_privacy)");
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=database/tenant_migrations");
    println!("cargo::rerun-if-changed=tests/migrations");
    println!("cargo::rerun-if-changed=database/queries");
}
