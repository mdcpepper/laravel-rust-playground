//! HTTP handlers for creating and listing users.

mod list;
pub(crate) mod registrations;

pub use list::index;
