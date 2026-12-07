//! Registration, session creation, invitations, and user listing.

use crate::ListUsersAction;

pub(crate) mod access_tokens;
pub(crate) mod invitation_acceptances;
pub(crate) mod invitation_resends;
pub(crate) mod invitations;
pub(crate) mod list;
pub(crate) mod registrations;
pub mod sessions;

/// User routes registered by the database-backed users provider.
pub type Users = list::Users<ListUsersAction>;
