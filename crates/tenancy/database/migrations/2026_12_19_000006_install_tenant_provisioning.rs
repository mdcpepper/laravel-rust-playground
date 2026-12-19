use laravel::db::Transaction;

/// Installs the operator entry point after the private management role writer.
///
/// # Errors
///
/// Returns a database error if the procedure cannot be installed.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.query(include_str!("../queries/install_tenant_provisioning.sql"))
        .unprepared()
        .await?;
    Ok(())
}
