use laravel::db::AnyTransaction;

/// Creates the permission catalog and registers the permission for granting roles.
///
/// # Errors
///
/// Returns a database error if the catalog or its constraints cannot be installed.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE TABLE permissions (key VARCHAR(255) PRIMARY KEY);
         CREATE TABLE role_permissions (
             role VARCHAR(255) REFERENCES roles(key) ON UPDATE CASCADE ON DELETE CASCADE,
             permission VARCHAR(255) REFERENCES permissions(key) ON UPDATE CASCADE ON DELETE CASCADE,
             PRIMARY KEY (role, permission)
         );
         INSERT INTO permissions VALUES ('roles.grant')",
    )
    .unprepared()
    .await?;
    Ok(())
}
