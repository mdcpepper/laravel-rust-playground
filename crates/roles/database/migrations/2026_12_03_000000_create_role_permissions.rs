use laravel::db::AnyTransaction;

/// Registers the permission catalog and validates existing assignments against database-defined roles.
///
/// # Errors
///
/// Returns a database error if the catalog or its constraints cannot be installed.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.query(
        "CREATE TABLE roles (key VARCHAR(255) PRIMARY KEY);
         CREATE TABLE permissions (key VARCHAR(255) PRIMARY KEY);
         CREATE TABLE role_permissions (
             role VARCHAR(255) REFERENCES roles(key) ON UPDATE CASCADE ON DELETE CASCADE,
             permission VARCHAR(255) REFERENCES permissions(key) ON UPDATE CASCADE ON DELETE CASCADE,
             PRIMARY KEY (role, permission)
         );
         INSERT INTO roles VALUES ('staff'), ('manager');
         INSERT INTO permissions VALUES ('users.list'), ('roles.grant');
         INSERT INTO role_permissions VALUES ('manager', 'roles.grant');
         ALTER TABLE user_roles
             DROP CONSTRAINT user_roles_role_check,
             ADD FOREIGN KEY (role) REFERENCES roles(key) ON UPDATE CASCADE ON DELETE CASCADE",
    )
    .unprepared()
    .await?;
    Ok(())
}
