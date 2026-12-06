//! Account registration, invitations, session authentication and user listing.
//!
//! [Registration and invitation](http::handlers) both create accounts without
//! roles. An invitation keeps the [account](User) pending until the recipient
//! verifies the address and chooses a password.
//!
//! See [`ListUsers`] for a protected HTTP handler and [`InviteUsers`] for
//! requesting an invitation permit from an authenticated actor. The
//! [permit guide](../roles/struct.Permit.html) explains what each service
//! rechecks.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
pub mod invitations;
mod password;
mod provider;
mod repository;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod service;
mod session_auth;

#[cfg(test)]
mod testing;
mod user;

pub use data::{NewAccount, UserData, UserEmail, UserName, UsersPage};
pub use invitations::{CancelInvitation, InviteUsers};
pub use password::AccountPassword;
pub use provider::UsersServiceProvider;
pub use service::UsersService;
pub use session_auth::configure_session_auth;
pub use user::{ApprovedUsersPage, ListUsers, User, UserFactory, UserPolicy};
