//! Access to the accounts in the user directory.

mod database;

use crate::UsersPage;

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
    /// Returns an error if counting fails. Row errors are yielded by the page.
    fn list(&self, page: u64) -> impl Future<Output = laravel::Result<UsersPage>> + Send;
}

impl Repository {
    pub(crate) async fn list(&self, page: u64) -> laravel::Result<UsersPage> {
        match self {
            Self::Database => database::DatabaseUsersRepository.list(page).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.list(page).await,
        }
    }
}
