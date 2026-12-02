//! Account values and paginated results returned by the user directory.

mod email;
mod name;
mod page;
mod user;

pub use email::UserEmail;
pub use name::UserName;
pub(crate) use page::UserRows;
pub use page::UsersPage;
pub use user::UserData;
