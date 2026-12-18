//! A sibling of the repository in the library's module tree.

/// Attempt to read reports directly.
pub fn export() {
    let _ = laravel::db::table("reports").count();
}
