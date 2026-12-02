//! Application access to the user directory.

use crate::UsersPage;
use crate::repository::Repository;

#[cfg(test)]
use crate::repository::MockUsersRepository;

/// Provides access to the user directory from HTTP handlers and other application code.
#[derive(Debug, Default)]
pub struct UsersService {
    /// Source of the accounts returned by directory queries.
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

    /// Builds a directory service backed by a mock repository.
    #[cfg(test)]
    pub(crate) fn with_repository(repository: MockUsersRepository) -> Self {
        Self {
            repository: Repository::Mock(repository),
        }
    }
}

/// Exercises directory ordering, lazy row reads, and pagination bounds.
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "laravel::test moves the test body into an inner function without its doc comments"
)]
mod tests {
    use laravel::stream::TryStreamExt;
    use laravel::testing::prelude::*;

    use super::UsersService;
    use crate::{User, UsersServiceProvider};

    /// Builds a test application with the users provider and a fresh database.
    fn users_app() -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(UsersServiceProvider::default());
            })
            .refresh_database()
            .create()
    }

    /// Reads the second page directly from the service after filling the first page.
    #[laravel::test(app = users_app)]
    async fn the_users_service_lists_accounts_without_an_http_request(app: Application) -> laravel::Result<()> {
        User::factory().count(15).create().await?;

        let first = User::factory().create().await?;
        let second = User::factory().create().await?;
        let service = app.resolve::<UsersService>().await;

        let mut page = service.list_users(2).await?;

        assert_eq!(page.current_page(), 2);
        assert_eq!(page.per_page(), 15);
        assert_eq!(page.total(), 17);

        let mut accounts = Vec::new();

        while let Some(user) = page.try_next().await? {
            accounts.push((user.id, String::from(user.name), String::from(user.email)));
        }

        assert_eq!(
            accounts,
            [
                (first.id, first.name, first.email),
                (second.id, second.name, second.email)
            ]
        );

        Ok(())
    }

    /// Replaces an account after opening the page and expects the stream to yield its replacement.
    #[laravel::test(app = users_app)]
    async fn directory_rows_are_read_when_the_page_is_polled(app: Application) -> laravel::Result<()> {
        let original = User::factory().create().await?;
        let service = app.resolve::<UsersService>().await;

        let mut page = service.list_users(1).await?;
        assert_eq!(page.total(), 1);

        original.delete().await?;

        let replacement = User::factory().create().await?;

        assert_eq!(page.try_next().await?.map(|user| user.id), Some(replacement.id));
        assert!(page.try_next().await?.is_none(), "expected only the replacement user");

        Ok(())
    }

    /// Checks that zero selects the first page and an oversized page keeps the directory total.
    #[laravel::test(app = users_app)]
    async fn out_of_range_page_numbers_keep_the_directory_pagination_bounds(app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;
        let service = app.resolve::<UsersService>().await;

        let mut first = service.list_users(0).await?;

        assert_eq!(first.current_page(), 1);
        assert_eq!(first.try_next().await?.map(|row| row.id), Some(user.id));

        drop(first);

        let mut past_end = service.list_users(u64::MAX).await?;

        assert_eq!(past_end.current_page(), u64::from(u32::MAX));
        assert_eq!(past_end.total(), 1);

        assert!(
            past_end.try_next().await?.is_none(),
            "expected an empty page past the end"
        );

        Ok(())
    }
}
