//! Operations for listing accounts and managing invitations.

pub(crate) mod cancel_invitation;
pub(crate) mod issue_invitation;
pub(crate) mod list_users;
pub(crate) mod resend_invitation;

use crate::repository::{DatabaseInvitationRepository, DatabaseUsersRepository};

/// Lists an authorized page of accounts in PostgreSQL.
pub type ListUsersAction = list_users::Action<DatabaseUsersRepository>;

/// Reserves an account and stores its invitation in PostgreSQL.
pub type IssueInvitation = issue_invitation::Action<DatabaseUsersRepository, DatabaseInvitationRepository>;

/// Cancels an owned invitation in PostgreSQL.
pub type CancelInvitationAction = cancel_invitation::Action<DatabaseInvitationRepository>;

/// Resends an owned invitation in PostgreSQL.
pub type ResendInvitationAction = resend_invitation::Action<DatabaseInvitationRepository>;
