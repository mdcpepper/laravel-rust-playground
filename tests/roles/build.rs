//! Tracks the account migrations embedded in the roles test host.

/// Rebuilds the host when migrations are added or removed.
fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}
