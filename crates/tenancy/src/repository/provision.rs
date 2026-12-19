//! Exclusive tenant context and operator writes on a single PostgreSQL transaction.

use kernel::{TenancyId, TenantId, UserId, database::postgres_transaction};
use laravel::{db::Transaction, str::ulid};

use crate::actions::ProvisionRequest;

/// A single tenant selection for the lifetime of a borrowed transaction.
///
/// A raw transaction and a tenant identifier convey no operator authority.
///
/// ```compile_fail,E0308
/// # use laravel::db::Transaction;
/// # use tenancy::TenantTransaction;
/// fn scoped(_: &mut TenantTransaction<'_, '_>) {}
/// fn unscoped(tx: &mut Transaction<'_>) { scoped(tx); }
/// ```
#[derive(Debug)]
pub struct TenantTransaction<'tx, 'conn> {
    /// Exclusively borrowed until the scoped operation completes.
    tx: &'tx mut Transaction<'conn>,
    /// Generated locally and bound before any tenant writes.
    tenant: TenantId,
}

impl<'tx, 'conn> TenantTransaction<'tx, 'conn> {
    /// The organisation bound to this PostgreSQL transaction.
    pub(super) fn tenant(&self) -> TenantId {
        self.tenant
    }

    /// Creates fresh identities only for a console-authorized request.
    ///
    /// # Errors
    ///
    /// Rejects an existing selection, an ineligible account or any incomplete write.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for the new IDs.
    pub(super) async fn provision(tx: &'tx mut Transaction<'conn>, request: ProvisionRequest) -> laravel::Result<Self> {
        let (name, account) = request.into_parts();
        let tx = postgres_transaction(tx)?;
        let tenant = TenantId::from(ulid());
        let id = tenant.to_string();
        let selected = kernel::query_file!(tx, "database/queries/bind_tenant.sql", &id; scalar<String>).await?;
        if selected.as_ref() != Some(&id) {
            return Err(laravel::Error::msg("The transaction already has a tenant."));
        }

        let mut scoped = TenantTransaction { tx, tenant };
        scoped.create(&name, account).await?;
        Ok(scoped)
    }

    /// Writes both identities and grants management to this exact new period of access.
    ///
    /// # Errors
    ///
    /// Propagates database errors and rejects skipped inserts.
    ///
    /// # Panics
    ///
    /// Panics if randomness is unavailable for the tenancy ULID.
    async fn create(&mut self, name: &str, account: UserId) -> laravel::Result<()> {
        let tenancy = TenancyId::from(ulid());
        kernel::query_file!(
            self.tx,
            "database/queries/provision_tenant.sql",
            self.tenant.to_string(),
            name,
            tenancy.to_string(),
            account.to_string(),
            laravel::now().timestamp()
        )
        .await?;

        Ok(())
    }
}
