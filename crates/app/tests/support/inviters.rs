//! Accounts authorized to issue invitations.

use users::{InviteUsers, User};

#[path = "roles.rs"]
mod roles;
pub(super) use roles::assign_role;

/// Creates an account whose only permission is to invite users.
pub(super) async fn inviter() -> laravel::Result<User> {
    let user = User::factory().create().await?;

    assign_role(&user, "recruiters", &[InviteUsers::PERMISSION]).await?;

    Ok(user)
}
