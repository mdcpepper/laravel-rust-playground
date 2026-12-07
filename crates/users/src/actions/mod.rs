//! Operations for listing accounts and issuing invitations.

pub(crate) mod issue_invitation;
pub(crate) mod list_users;

use crate::repository::{DatabaseInvitationRepository, DatabaseUsersRepository};

/// Lists an authorized page of accounts in PostgreSQL.
pub type ListUsersAction = list_users::Action<DatabaseUsersRepository>;

/// Reserves an account and stores its invitation in PostgreSQL.
pub type IssueInvitation = issue_invitation::Action<DatabaseUsersRepository, DatabaseInvitationRepository>;
