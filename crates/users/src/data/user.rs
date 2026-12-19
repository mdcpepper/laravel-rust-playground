//! Account details used when creating and listing users.

use kernel::UserId;
use laravel::hash::PasswordHash;

use super::{UserEmail, UserName};

/// Details and prepared credential for a new, unverified account.
#[derive(Debug)]
pub struct NewAccount {
    /// The user's display name.
    pub name: UserName,

    /// The address whose uniqueness is checked on insert.
    pub email: UserEmail,

    /// The credential to store for the account.
    pub password: PasswordHash,
}

/// Account details returned on creation and when listing active users.
///
/// ```
/// use kernel::UserId;
/// use users::UserData;
/// fn account(user: UserData) -> UserId { user.id }
/// ```
///
/// ```compile_fail,E0308
/// use kernel::InvitationId;
/// use users::UserData;
/// fn invitation(user: UserData) -> InvitationId { user.id }
/// ```
#[derive(Debug)]
pub struct UserData {
    /// The account's ULID.
    pub id: UserId,

    /// The user's display name.
    pub name: UserName,

    /// The account's email address.
    pub email: UserEmail,
}
