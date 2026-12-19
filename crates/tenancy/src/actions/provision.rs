//! Trusted operator entry point for the first period of access.

use kernel::{TenantId, UserId, parse_ulid};
use laravel::{
    console::{Console, command},
    container::Inject,
    db,
    str::Ulid,
};

use crate::repository::{DatabaseTenancyRepository, TenancyRepository};

/// Create a tenant and grant role management to an existing account.
///
/// # Errors
///
/// Rejects invalid names, missing or pending accounts and database failures.
///
/// # Panics
///
/// Panics if the operating system cannot supply randomness for the new IDs.
#[command("tenants:create")]
async fn create(
    /// Organisation display name.
    name: String,
    /// Existing account ULID verified by the operator.
    #[arg(value_parser = parse_ulid)]
    account: Ulid,
    action: Inject<ProvisionTenantAction>,
    console: &mut Console,
) -> laravel::Result<()> {
    let request = ProvisionRequest {
        name,
        account: account.into(),
    };
    let tenant = db::transaction(async |tx| action.execute(tx, request).await).await?;
    console.line(tenant.to_string());
    Ok(())
}

/// Only this command can authorize creation for the selected account.
#[derive(Debug)]
pub struct ProvisionRequest {
    /// Organisation display name.
    name: String,
    /// Account verified by the operator.
    account: UserId,
}

impl ProvisionRequest {
    /// Consumes the one-use request before issuing the tenant transaction.
    pub(crate) fn into_parts(self) -> (String, UserId) {
        (self.name, self.account)
    }
}

/// Creates a tenant and its first management grant together.
#[derive(Debug, Default)]
pub(crate) struct ProvisionTenantAction<R = DatabaseTenancyRepository> {
    /// Writes the organisation and the first tenancy on the caller's transaction.
    tenancies: R,
}

impl<R: TenancyRepository> ProvisionTenantAction<R> {
    /// Provisions the organisation selected by the trusted console.
    ///
    /// # Errors
    ///
    /// Returns validation, eligibility or storage errors to abort the transaction.
    async fn execute(&self, tx: &mut db::Transaction<'_>, request: ProvisionRequest) -> laravel::Result<TenantId> {
        let name = &request.name;
        if name.trim().is_empty() || name.chars().count() > 255 || name.chars().any(char::is_control) {
            return Err(laravel::Error::msg(
                "Enter a single-line tenant name of 1 to 255 characters.",
            ));
        }

        self.tenancies.provision(tx, request).await
    }
}
