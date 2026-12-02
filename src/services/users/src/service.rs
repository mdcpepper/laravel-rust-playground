use laravel::pagination::Paginator;

use crate::UserData;
#[cfg(test)]
use crate::repository::MockUsersRepository;
use crate::repository::Repository;

/// Provides access to the user directory from HTTP handlers and other application code.
#[derive(Debug, Default)]
pub struct UsersService {
    repository: Repository,
}

impl UsersService {
    /// Returns a 1-based page of up to 15 users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns an error if the users cannot be counted or loaded.
    pub async fn list_users(&self, page: u64) -> laravel::Result<Paginator<UserData>> {
        self.repository.list(page).await
    }

    #[cfg(test)]
    pub(crate) fn with_repository(repository: MockUsersRepository) -> Self {
        Self {
            repository: Repository::Mock(repository),
        }
    }
}
