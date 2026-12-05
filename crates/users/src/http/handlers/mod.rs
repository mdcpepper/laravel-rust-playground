//! HTTP handlers for creating and listing users.

pub(crate) mod invitation_acceptances;
pub(crate) mod invitations;
mod list;
pub(crate) mod registrations;

pub use list::index;
