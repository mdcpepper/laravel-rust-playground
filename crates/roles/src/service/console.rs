//! Trusted console access to role creation and assignment for hosts that opt in.

use laravel::{
    console::{Console, command},
    container::Inject,
    db,
    str::Ulid,
};

use kernel::database::postgres_transaction;

use crate::{ManageRoles, RoleKey, RolesService, data::RoleDefinition, repository::DatabaseRolesRepository};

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
    let role = RoleDefinition {
        key: RoleKey::new(key),
        name,
        permissions: vec![ManageRoles::PERMISSION.key().to_owned()],
    };

    let key = db::transaction(async |tx| {
        if !DatabaseRolesRepository::lock_recipient(tx, account).await? {
            return Err(laravel::Error::msg(format!(
                "Account {account} does not exist or has a pending invitation."
            )));
        }

        let role = service.create_role_in(tx, role).await?;

        let assignment = sqlx::query_file!(
            "database/queries/grant_role.sql",
            account.to_string(),
            role.key.as_str()
        )
        .execute(&mut *postgres_transaction(tx)?.native().await?)
        .await?;

        if assignment.rows_affected() != 1 {
            return Err(laravel::Error::msg("The new role could not be assigned."));
        }

        Ok(role.key)
    })
    .await?;

    console.success(format!("Assigned role {} to account {account}.", key.as_str()));

    Ok(())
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
