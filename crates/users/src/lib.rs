//! Account registration, invitations, session authentication and user listing.
//!
//! [Registration and invitation](http::handlers) both create accounts without
//! roles. An invitation keeps the [account](User) pending until the recipient
//! verifies the address and chooses a password. Acceptance assigns any requested
//! roles after rechecking the inviter's authority and their reachable powers.
//! After registration or acceptance, [start a session](http::handlers::sessions::store)
//! to use the account's permissions on subsequent requests.
//!
//! For a protected read, [`ListUsers`] shows how a handler passes the approved
//! page to [the listing action](ListUsersAction). For a write, compare [issuing an invitation](IssueInvitation)
//! with [cancelling](CancelInvitation) or [resending](ResendInvitation) one. All require `users.invite`,
//! and only the original inviter can cancel or resend a live invitation.
//! See the [authorization overview](../roles/index.html) for how an account gets a permission.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod actions;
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

pub use actions::list_users::{ApprovedUsersPage, ListUsers};
pub use actions::{
    AcceptInvitation, CancelInvitationAction, IssueInvitation, ListUsersAction, RegisterUser, ResendInvitationAction,
};
pub use data::{NewAccount, UserData, UserEmail, UserName, UsersPage};
pub use invitations::{CancelInvitation, InviteUsers, ResendInvitation};
pub use password::{AccountPassword, HashedAccountPassword};
pub use provider::UsersServiceProvider;
pub use service::UsersService;
pub use session_auth::configure_session_auth;
pub use user::{User, UserFactory, UserPolicy};
