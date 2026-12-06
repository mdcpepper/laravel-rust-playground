//! Trusted console access to role creation and assignment for hosts that opt in.

use kernel::parse_ulid;
use laravel::{
    console::{Console, command},
    container::Inject,
    db,
    str::Ulid,
};

use crate::{RoleKey, RolesService};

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
    service: Inject<RolesService>,
    console: &mut Console,
) -> laravel::Result<()> {
    let key = service.bootstrap(account, RoleKey::new(key), name).await?;

    console.success(format!("Assigned role {} to account {account}.", key.as_str()));

    Ok(())
}

impl RolesService {
    /// Creates a management role and assigns it to an eligible account in one transaction.
    ///
    /// # Errors
    ///
    /// Rejects ineligible accounts, invalid definitions and existing keys. A failed assignment
    /// rolls back the new role.
    async fn bootstrap(&self, account: Ulid, key: RoleKey, name: String) -> laravel::Result<RoleKey> {
        db::transaction(async |tx| self.repository.bootstrap_management(tx, account, key, name).await).await
    }
}
