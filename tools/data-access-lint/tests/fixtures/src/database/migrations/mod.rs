//! An application module named migrations has no migration privileges.

/// Attempt to write directly to the permission catalog.
pub fn register(tx: &mut laravel::db::Transaction<'_>) {
    let _ = tx.query("INSERT INTO permissions (key) VALUES ('users.list')");
}
