use crate::UsersPage;
use crate::repository::Repository;

#[cfg(test)]
use crate::repository::MockUsersRepository;

/// Provides access to the user directory from HTTP handlers and other application code.
#[derive(Debug, Default)]
pub struct UsersService {
    repository: Repository,
}

impl UsersService {
    /// Counts the directory and returns a stream of up to 15 users in ascending ID order.
    /// Page numbers start at 1.
    ///
    /// # Errors
    ///
    /// Returns an error if counting fails. Reading a row can fail when the page is polled.
    pub async fn list_users(&self, page: u64) -> laravel::Result<UsersPage> {
        self.repository.list(page).await
    }

    #[cfg(test)]
    pub(crate) fn with_repository(repository: MockUsersRepository) -> Self {
        Self {
            repository: Repository::Mock(repository),
        }
    }
}
