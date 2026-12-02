//! Access to the accounts in the user directory.

mod database;

use laravel::pagination::Paginator;

use crate::UserData;
pub use database::DatabaseUsersRepository;

/// Reads user accounts for the directory.
#[cfg_attr(test, mockall::automock)]
pub trait UsersRepository {
    /// Returns a 1-based page of up to 15 users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns an error if the users cannot be counted or loaded.
    fn list(&self, page: u64) -> impl Future<Output = laravel::Result<Paginator<UserData>>> + Send;
}
