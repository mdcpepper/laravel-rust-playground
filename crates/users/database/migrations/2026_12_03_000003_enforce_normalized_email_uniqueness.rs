use laravel::db::AnyTransaction;

/// Compares addresses using Unicode whitespace and case folding, including existing rows.
///
/// # Errors
///
/// Index creation fails if existing accounts already share an equivalent address.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/normalized_email_index.sql"))
        .unprepared()
        .await?;

    Ok(())
}
