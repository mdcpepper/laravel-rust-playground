use laravel::db::Transaction;

/// Adds account eligibility in its own transaction so PostgreSQL releases the
/// exclusive table lock before the reservation update and credential lookups.
///
/// # Errors
///
/// Returns a database error if the eligibility columns cannot be added.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/global_account_eligibility.sql"))
        .statement()
        .await?;

    Ok(())
}
