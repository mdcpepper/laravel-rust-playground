//! Account registration, invitations, sessions, personal access tokens and user listing.
//!
//! [Registration and invitation](http::handlers) both create accounts without
//! roles. An invitation keeps the [account](User) pending until the recipient
//! verifies the address and chooses a password. Acceptance assigns any requested
//! roles after rechecking the inviter's authority and their reachable powers.
//! After registration or acceptance, [start a session](http::handlers::sessions::store)
//! to use the account's permissions on subsequent requests. A verified password
//! or a browser session can authorize [token issuance](access_tokens).
//! Revocation requires the owner's browser session and a CSRF check.
//!
//! [Credential middleware](roles::api_credentials()) verifies the session or
//! bearer token on each permit-protected route. For a read, [`ListUsers`]
//! shows how a handler passes the approved page to [the listing action](ListUsersAction).
//! For a write, compare [issuing an invitation](IssueInvitationAction)
//! with [cancelling](CancelInvitation) or [resending](ResendInvitation) one.
//! All three require `users.invite`. Only the original inviter can cancel or resend a live invitation.
//! Issuing or resending an invitation with roles also requires `roles.grant`.
//! See the [authorization overview](../roles/index.html) for how an account gets a permission.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

pub mod access_tokens;
mod actions;
mod data;
pub mod http;
pub mod invitations;
mod password;
mod provider;
mod repository;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod session_auth;

#[cfg(test)]
mod testing;
mod user;

pub use actions::{
    AcceptInvitationAction, CancelInvitationAction, CreateAccountAction, IssueInvitationAction, ListUsers,
    ListUsersAction, RegisterUserAction, ResendInvitationAction,
};
pub use data::{NewAccount, UserData, UserEmail, UserName, UsersPage};
pub use http::handlers::UsersApi;
pub use invitations::{CancelInvitation, InviteUsers, InviteWithRoles, ResendInvitation};
pub use password::{AccountPassword, HashedAccountPassword};
pub use provider::UsersServiceProvider;
pub use session_auth::configure_session_auth;
pub use user::{User, UserFactory};
