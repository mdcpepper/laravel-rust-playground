//! Package seeders use the same checked queries as repositories.

/// Check the seed write and try an unchecked file on the same transaction.
pub fn seed(tx: &mut laravel::db::Transaction<'_>) {
    let _ = kernel::query_file!(tx, "../../crates/roles/database/queries/rename_role.sql", "staff", "Staff");

    #[cfg(feature = "violations")]
    let _ = tx.query(include_str!("../register.sql"));

    #[cfg(feature = "violations")]
    let _ = laravel::db::table("users");
}
