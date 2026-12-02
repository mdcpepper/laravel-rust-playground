//! Access to the accounts in the user directory.

mod database;

use laravel::db::AnyTransaction;

use crate::UsersPage;

/// Selects the source of account data for the directory service.
#[derive(Debug, Default)]
pub(crate) enum Repository {
    /// Reads accounts from the application's database.
    #[default]
    Database,

    /// Supplies controlled results for service consumers in tests.
    #[cfg(test)]
    Mock(MockUsersRepository),
}

/// Reads user accounts for the directory.
pub(crate) trait UsersRepository {
    /// Returns a 1-based page of up to 15 users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns an error if counting fails. Row errors are yielded by the page.
    fn list<'tx>(
        &self,
        tx: &'tx mut AnyTransaction<'_>,
        page: u64,
    ) -> impl Future<Output = laravel::Result<UsersPage<'tx>>> + Send;
}

#[cfg(test)]
mockall::mock! {
    /// Supplies preset directory pages for HTTP tests.
    #[derive(Debug)]
    pub(crate) UsersRepository {
        /// Supplies a page of test rows independent of the database cursor's lifetime.
        pub(crate) fn page(&self, page: u64) -> laravel::Result<UsersPage<'static>>;
    }
}

#[cfg(test)]
impl UsersRepository for MockUsersRepository {
    fn list<'tx>(
        &self,
        _: &'tx mut AnyTransaction<'_>,
        page: u64,
    ) -> impl Future<Output = laravel::Result<UsersPage<'tx>>> + Send {
        std::future::ready(self.page(page))
    }
}

impl Repository {
    /// Opens the requested directory page using the selected repository.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository cannot open the page.
    pub(crate) async fn list<'tx>(
        &self,
        tx: &'tx mut AnyTransaction<'_>,
        page: u64,
    ) -> laravel::Result<UsersPage<'tx>> {
        match self {
            Self::Database => database::DatabaseUsersRepository.list(tx, page).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.list(tx, page).await,
        }
    }
}
