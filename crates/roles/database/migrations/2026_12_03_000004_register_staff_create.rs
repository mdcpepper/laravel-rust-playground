use laravel::db::AnyTransaction;

/// Registers the permission for creating staff accounts with initial roles.
///
/// # Errors
///
/// Returns an error if the permission cannot be inserted.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("2026_12_03_000004_register_staff_create.sql"))
        .insert()
        .await?;

    Ok(())
}
