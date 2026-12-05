//! JSON representations of user accounts.

mod user;

pub use user::UserResource;
pub(crate) use user::{CreatedAccount, CreatedInvitation};
