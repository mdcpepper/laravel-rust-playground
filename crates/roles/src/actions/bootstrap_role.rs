//! Trusted console access to role creation and assignment for hosts that opt in.

use laravel::{
    console::{Console, command},
    container::Inject,
    db,
    str::Ulid,
};

use kernel::parse_ulid;

use crate::{
    RoleKey,
    repository::{DatabaseRolesRepository, RolesRepository},
};

/// Bootstrap or recover role management by assigning a new role with only roles.manage.
///
/// # Errors
///
/// Rejects ineligible accounts, invalid definitions and existing keys. Storage errors roll back the operation.
#[command("roles:bootstrap")]
async fn bootstrap(
    /// ULID of an existing, non-pending account. Verify ownership before granting access.
    #[arg(value_parser = parse_ulid)]
    account: Ulid,

    /// Unused, permanent role key.
    key: String,

    /// Display name for the new role.
    name: String,

    action: Inject<BootstrapRoleAction>,

    console: &mut Console,
) -> laravel::Result<()> {
    let request = BootstrapRoleRequest {
        account,
        key: RoleKey::new(key),
        name,
    };

    let key = db::transaction(async |tx| action.execute(tx, request).await).await?;

    console.success(format!("Assigned role {} to account {account}.", key.as_str()));

    Ok(())
}

/// Only the console command can construct the request authorizing recovery for this account.
#[derive(Debug)]
pub struct BootstrapRoleRequest {
    /// Account selected by the operator.
    account: Ulid,

    /// Permanent key for the new role.
    key: RoleKey,

    /// Display name entered by the operator.
    name: String,
}

impl BootstrapRoleRequest {
    /// Consumes the operator's request for storage on the checked account.
    pub(crate) fn into_parts(self) -> (Ulid, RoleKey, String) {
        (self.account, self.key, self.name)
    }
}

/// Bootstraps role management for the trusted console command.
#[derive(Debug, Default)]
pub(crate) struct BootstrapRoleAction<R = DatabaseRolesRepository> {
    /// Storage for this operation.
    repository: R,
}

impl<R: RolesRepository> BootstrapRoleAction<R> {
    /// Creates a management role and assigns it to an eligible account in one transaction.
    ///
    /// # Errors
    ///
    /// Rejects ineligible accounts, invalid definitions and existing keys. A failed assignment
    /// rolls back the new role.
    pub(crate) async fn execute(
        &self,
        tx: &mut db::Transaction<'_>,
        request: BootstrapRoleRequest,
    ) -> laravel::Result<RoleKey> {
        self.repository.bootstrap_management(tx, request).await
    }
}
