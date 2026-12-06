use laravel::db::AnyTransaction;

/// Installs permission mappings, directed grant rules and the view of qualifying
/// assignment paths shared by grant checks and catalog queries.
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
         CREATE TABLE role_grant_rules (
             source VARCHAR(255) REFERENCES roles(key) ON UPDATE CASCADE ON DELETE CASCADE,
             target VARCHAR(255) REFERENCES roles(key) ON UPDATE CASCADE ON DELETE CASCADE,
             PRIMARY KEY (source, target)
         );
         CREATE VIEW active_role_grant_rules AS
             SELECT rule.source, rule.target FROM role_grant_rules rule
             JOIN role_permissions rp ON rp.role = rule.source AND rp.permission = 'roles.grant';
         CREATE VIEW role_grant_paths AS
             SELECT ur.user_id, rule.source, rule.target FROM user_roles ur
             JOIN active_role_grant_rules rule ON rule.source = ur.role;
         INSERT INTO permissions VALUES ('roles.grant')",
    )
    .unprepared()
    .await?;
    Ok(())
}
