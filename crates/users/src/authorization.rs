//! Authorization policy for listing user accounts.

use roles::{All, CanListUsers, IsStaff, Permit};

/// The directory requires staff membership and the permission to list users.
pub type ListUsersPermit = Permit<All<IsStaff, CanListUsers>>;
