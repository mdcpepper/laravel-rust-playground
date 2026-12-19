use laravel::db::Transaction;

/// Marks existing reservations and switches account lookups to explicit eligibility.
///
/// # Errors
///
/// Returns a database error if the update, views or credential procedures fail.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/install_account_lookups.sql"))
        .unprepared()
        .await?;

    Ok(())
}
