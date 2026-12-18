//! A binary named users cannot inherit the library's storage permissions.

/// A module with the library's name in a separate compilation unit.
#[cfg(feature = "bin-bypass")]
pub mod repository {
    /// Try to use the library's storage exception from the command.
    pub fn export() {
        let _ = laravel::db::table("users");
    }
}

/// Production command entry point.
fn main() {}
