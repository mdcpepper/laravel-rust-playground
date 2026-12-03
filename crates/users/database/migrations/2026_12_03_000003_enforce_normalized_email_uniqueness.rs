use laravel::db::AnyTransaction;

/// Compares addresses using Unicode whitespace and case folding, including existing rows.
///
/// # Errors
///
/// Index creation fails if existing accounts already share an equivalent address.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE UNIQUE INDEX users_normalized_email_unique ON users
         (casefold(regexp_replace(email COLLATE pg_unicode_fast, '^[[:space:]]+|[[:space:]]+$', '', 'g')))",
    )
    .statement()
    .await?;

    Ok(())
}
