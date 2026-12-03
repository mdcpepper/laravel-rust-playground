//! HTTP handlers for creating and listing users.

mod list;
pub(crate) mod registrations;
pub(crate) mod staff;

pub use list::index;
