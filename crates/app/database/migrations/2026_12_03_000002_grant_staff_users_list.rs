use laravel::db::AnyTransaction;

/// Grants `users.list` to every current and future staff member.
///
/// # Errors
///
/// Returns a database error if the permission mapping cannot be installed.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "INSERT INTO role_permissions (role, permission) VALUES ('staff', 'users.list')
         ON CONFLICT (role, permission) DO NOTHING",
    )
    .insert()
    .await?;

    Ok(())
}
