//! Migration SQL remains file-backed in the optional role schema.

/// Install the scoped tables on the host's migration transaction.
pub fn install(tx: &mut laravel::db::Transaction<'_>) {
    let _ = tx.query(include_str!("install.sql"));

    #[cfg(feature = "violations")]
    let _ = tx.query("SELECT 1");
}
