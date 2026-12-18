//! Accounts authorized to issue invitations.

use crate::accounts::Account;
use users::InviteUsers;

#[path = "roles.rs"]
mod roles;
pub(super) use roles::assign_role;

/// Creates an account whose only permission is to invite users.
///
/// # Errors
///
/// Returns a fixture or database error if account creation or role assignment fails.
pub(super) async fn inviter() -> laravel::Result<Account> {
    let user = Account::verified().create().await?;

    assign_role(&user, "recruiters", &[InviteUsers::PERMISSION]).await?;

    Ok(user)
}
