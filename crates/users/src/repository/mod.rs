//! Storage for the user directory.

mod database;

use laravel::db::AnyTransaction;
use roles::Permit;

use crate::{ListUsers, UsersPage};

/// Selects the source of account data for the directory service.
#[derive(Debug, Default)]
pub(super) enum Repository {
    /// Reads accounts from the application's database.
    #[default]
    Database,

    /// Supplies controlled results for service consumers in tests.
    #[cfg(test)]
    Mock(MockUsersRepository),
}

/// Reads user accounts for the directory.
pub(super) trait UsersRepository {
    /// Returns the approved directory page in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns a count error immediately. Row errors are yielded by the page.
    fn list<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> impl Future<Output = laravel::Result<UsersPage<'tx>>> + Send;
}

impl Repository {
    /// Returns a 1-based page of up to 15 users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns an error if counting fails. Row errors are yielded by the page.
    pub(super) async fn list<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        match self {
            Self::Database => database::DatabaseUsersRepository.list(permit, tx).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.list(permit, tx).await,
        }
    }
}

#[cfg(test)]
mockall::mock! {
    /// Supplies directory pages for HTTP tests.
    #[derive(Debug)]
    pub(super) UsersRepository {
        /// Supplies a page of test rows independent of the database cursor's lifetime.
        pub(super) fn page(&self, page: u64) -> laravel::Result<UsersPage<'static>>;
    }
}

#[cfg(test)]
impl UsersRepository for MockUsersRepository {
    fn list<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        _: &'tx mut AnyTransaction<'_>,
    ) -> impl Future<Output = laravel::Result<UsersPage<'tx>>> + Send {
        std::future::ready(self.page(permit.query.page()))
    }
}
