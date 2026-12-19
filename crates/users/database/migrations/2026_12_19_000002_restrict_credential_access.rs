use laravel::db::Transaction;

/// Allows digest checks and leased delivery without granting secret column reads.
///
/// # Errors
///
/// Returns a database error if the restricted operations cannot be installed.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/restrict_credential_access.sql"))
        .unprepared()
        .await?;

    Ok(())
}
