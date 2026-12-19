//! Tracks tenancy migrations and checked queries.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(permit_privacy)");
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=database/queries");
}
