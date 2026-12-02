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
        page: u64,
    ) -> laravel::Result<UsersPage<'tx>> {
        match self {
            Self::Database => database::list(permit, tx, page).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.page(page),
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
