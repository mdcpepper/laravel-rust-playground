//! HTTP handlers for creating and listing users.

pub(crate) mod invitation_acceptances;
mod list;
pub(crate) mod registrations;
pub(crate) mod staff;

pub use list::index;
