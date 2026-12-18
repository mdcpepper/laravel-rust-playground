//! This is ordinary application code despite its name.

/// Attempt to write a role.
pub fn insert() {
    let _ = laravel::db::query!("INSERT INTO roles DEFAULT VALUES");
}
