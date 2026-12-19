//! Account values and paginated lists of users.

mod email;
mod name;
mod user;

pub use email::UserEmail;
pub use name::UserName;
pub use user::{NewAccount, UserData};

/// Active accounts in ascending ULID order, streamed on the caller's transaction.
pub type UsersPage<'tx> = kernel::pagination::Page<'tx, UserData>;
