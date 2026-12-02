//! Access to the accounts in the user directory.

mod database;

use laravel::pagination::Paginator;

use crate::UserData;

#[derive(Debug, Default)]
pub(crate) enum Repository {
    #[default]
    Database,
    #[cfg(test)]
    Mock(MockUsersRepository),
}

/// Reads user accounts for the directory.
#[cfg_attr(test, mockall::automock)]
pub(crate) trait UsersRepository {
    /// Returns a 1-based page of up to 15 users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns an error if the users cannot be counted or loaded.
    fn list(&self, page: u64) -> impl Future<Output = laravel::Result<Paginator<UserData>>> + Send;
}

impl Repository {
    pub(crate) async fn list(&self, page: u64) -> laravel::Result<Paginator<UserData>> {
        match self {
            Self::Database => database::DatabaseUsersRepository.list(page).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.list(page).await,
        }
    }
}
