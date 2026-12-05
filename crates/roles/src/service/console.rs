//! Trusted console access to role creation and assignment for hosts that opt in.

use laravel::{
    console::{Console, command},
    container::Inject,
    db,
    str::Ulid,
};

use kernel::database::postgres_transaction;

use crate::{
    ManageRoles, RoleKey, RolesService,
    data::RoleDefinition,
    repository::{RolesRepository, insert_assignment},
};

/// Bootstrap or recover role management by assigning a new role with only roles.manage.
///
/// # Errors
///
/// Rejects ineligible accounts, invalid definitions and existing keys. Storage errors roll back the operation.
#[command("roles:bootstrap")]
async fn bootstrap(
    /// ULID of an existing, non-pending account. Verify ownership before granting access.
    #[arg(value_parser = parse_account)]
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
        let role = RoleDefinition {
            key,
            name,
            grantable_roles: vec![],
            permissions: vec![ManageRoles::PERMISSION.key().to_owned()],
        };

        db::transaction(async |tx| {
            if !self.repository.lock_recipient(tx, account).await? {
                return Err(laravel::Error::msg(format!(
                    "Account {account} does not exist or has a pending invitation."
                )));
            }

            let role = self.create_role_in(tx, role).await?;

            let created =
                insert_assignment(&mut *postgres_transaction(tx)?.native().await?, account, &role.key).await?;

            if !created {
                return Err(laravel::Error::msg("The new role could not be assigned."));
            }

            Ok(role.key)
        })
        .await
    }
}

/// Checks the round trip because the ULID decoder discards overflowing high bits.
///
/// # Errors
///
/// Rejects malformed or overflowing IDs before looking up the account.
fn parse_account(value: &str) -> Result<Ulid, &'static str> {
    value
        .parse::<Ulid>()
        .ok()
        .filter(|id| id.to_string().eq_ignore_ascii_case(value))
        .ok_or("Enter a valid 26-character account ULID.")
}
