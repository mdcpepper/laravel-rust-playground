//! Typechecked as a storage sibling with no right to issue operator authority.

use laravel::db::Transaction;

use crate::{TenantTransaction, actions::ProvisionRequest};

/// A valid request can be spent exactly once and holds an exclusive transaction borrow.
///
/// # Errors
///
/// Propagates provisioning and commit failures if run.
#[expect(dead_code, reason = "Only compiled by the privacy check")]
async fn handler(mut tx: Transaction<'_>, request: ProvisionRequest) -> laravel::Result<()> {
    #[cfg(probe = "operator")]
    let _ = ProvisionRequest {
        name: String::new(),
        account: laravel::str::ulid().into(),
    };

    #[cfg(probe = "forge")]
    let _ = TenantTransaction {
        tx: &mut tx,
        tenant: laravel::str::ulid().into(),
    };

    let scoped = TenantTransaction::provision(&mut tx, request).await?;
    #[cfg(probe = "commit")]
    tx.commit().await?;

    #[cfg(probe = "replace")]
    let _ = scoped.tx;

    let _tenant = scoped.tenant();
    #[cfg(probe = "reuse")]
    let _ = TenantTransaction::provision(&mut tx, request).await?;
    Ok(())
}
