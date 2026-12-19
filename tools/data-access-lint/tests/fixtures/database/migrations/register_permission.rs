//! Package migrations may populate the permission catalog.

/// Register the directory permission on the migration transaction.
pub fn register(tx: &mut laravel::db::Transaction<'_>) {
    let _ = tx.query(include_str!("../register.sql"));

    #[cfg(feature = "violations")]
    let _ = tx.query("INSERT INTO permissions (key) VALUES ('users.list')");
}
