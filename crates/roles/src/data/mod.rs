//! Account roles and role assignment data.

use laravel::str::Ulid;

mod permission;
mod role;
mod role_grant;
mod role_revocation;

pub use permission::{Permission, PermissionCatalog};
pub use role::{EditRole, ManageRoles, RoleKey, RolePolicy};
pub(crate) use role::{RoleChanges, RoleDefinition};
pub use role_grant::{GrantRoles, RoleGrantData};
pub use role_revocation::RevokeRole;

/// Checks the round trip because the ULID decoder discards overflowing high bits.
///
/// # Errors
///
/// Rejects malformed or overflowing IDs before looking up the account.
pub(crate) fn parse_account(value: &str) -> Result<Ulid, &'static str> {
    value
        .parse::<Ulid>()
        .ok()
        .filter(|id| id.to_string().eq_ignore_ascii_case(value))
        .ok_or("Enter a valid 26-character account ULID.")
}
