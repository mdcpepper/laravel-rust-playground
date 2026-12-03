use laravel::db::AnyTransaction;

/// Allows managers to assign roles to other accounts.
///
/// # Errors
///
/// Returns a database error if the permission mapping cannot be installed.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "INSERT INTO role_permissions (role, permission) VALUES ('manager', 'roles.grant')
         ON CONFLICT (role, permission) DO NOTHING",
    )
    .insert()
    .await?;

    Ok(())
}
