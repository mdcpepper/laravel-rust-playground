use laravel::db::Transaction;

/// Installs the local role catalog after the host's tenancy and recipient relations.
///
/// # Errors
///
/// Returns a database error if the tenant or permission schema is missing.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/create_tenant_roles.sql")).unprepared().await?;
    Ok(())
}
