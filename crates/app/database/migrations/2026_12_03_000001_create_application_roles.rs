use laravel::db::AnyTransaction;

/// Creates the application's roles before assigning their default permissions.
///
/// # Errors
///
/// Returns a database error if the roles cannot be stored.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query("INSERT INTO roles (key) VALUES ('staff'), ('manager') ON CONFLICT (key) DO NOTHING")
        .insert()
        .await?;

    Ok(())
}
