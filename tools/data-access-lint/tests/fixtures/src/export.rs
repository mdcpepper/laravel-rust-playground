//! A module declared in repository code via `#[path]` still lives outside storage.

/// Attempt to read the account table.
pub fn export() {
    let _ = laravel::db::table("users");
}
