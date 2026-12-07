//! Registration, invitation creation and acceptance, and user listing.

pub(crate) mod invitation_acceptances;
pub(crate) mod invitation_resends;
pub(crate) mod invitations;
pub(crate) mod list;
pub(crate) mod registrations;

/// User routes registered by the database-backed users provider.
pub type Users = list::Users<crate::UsersService>;
