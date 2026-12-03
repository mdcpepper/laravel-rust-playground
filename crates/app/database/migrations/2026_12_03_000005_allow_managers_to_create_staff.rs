use laravel::db::AnyTransaction;

/// Grants the staff creation permission to managers.
///
/// # Errors
///
/// Returns an error if the permission mapping cannot be inserted.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("2026_12_03_000005_allow_managers_to_create_staff.sql"))
        .insert()
        .await?;

    Ok(())
}
