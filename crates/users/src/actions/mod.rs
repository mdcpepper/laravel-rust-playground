//! Operations for registering and listing accounts and managing invitations.

pub(crate) mod accept_invitation;
pub(crate) mod cancel_invitation;
pub(crate) mod issue_invitation;
pub(crate) mod list_users;
pub(crate) mod register_user;
pub(crate) mod resend_invitation;

use crate::repository::{DatabaseInvitationRepository, DatabaseUsersRepository};

/// Registers an unverified account in PostgreSQL.
pub type RegisterUser = register_user::Action<DatabaseUsersRepository>;

/// Accepts a pending invitation in PostgreSQL.
pub type AcceptInvitation = accept_invitation::Action<DatabaseInvitationRepository>;

/// Lists an authorized page of accounts in PostgreSQL.
pub type ListUsersAction = list_users::Action<DatabaseUsersRepository>;

/// Reserves an account and stores its invitation in PostgreSQL.
pub type IssueInvitation = issue_invitation::Action<DatabaseUsersRepository, DatabaseInvitationRepository>;

/// Cancels an owned invitation in PostgreSQL.
pub type CancelInvitationAction = cancel_invitation::Action<DatabaseInvitationRepository>;

/// Resends an owned invitation in PostgreSQL.
pub type ResendInvitationAction = resend_invitation::Action<DatabaseInvitationRepository>;
