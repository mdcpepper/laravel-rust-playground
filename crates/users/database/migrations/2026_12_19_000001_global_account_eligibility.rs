use laravel::db::Transaction;

/// Keeps account eligibility independent of the caller's invitation visibility.
///
/// # Errors
///
/// Returns a database error if the account column, view or credential lookups cannot be installed.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/global_account_eligibility.sql"))
        .unprepared()
        .await?;

    Ok(())
}
