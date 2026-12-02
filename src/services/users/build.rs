//! Tells Cargo to rebuild the embedded migrations when their directory changes.

fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
}
