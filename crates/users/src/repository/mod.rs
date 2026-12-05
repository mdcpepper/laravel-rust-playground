//! Storage for accounts, session credentials and invitations.

pub(super) mod authentication;
mod database;
mod invitations;

pub(super) use database::DatabaseUsersRepository;
#[cfg(test)]
pub(super) use invitations::MockDatabaseInvitationRepository as MockInvitationRepository;
pub(super) use invitations::{DatabaseInvitationRepository, InvitationRepository};

use laravel::{db::AnyTransaction, str::Ulid};
use roles::Permit;

use crate::{ListUsers, NewAccount, UserData, UsersPage};

/// Creates and lists user accounts.
pub trait UsersRepository: Send + Sync + 'static {
    /// Inserts the account with the supplied ID.
    ///
    /// # Errors
    ///
    /// Returns an email field error for a duplicate address, or a storage or decoding error.
    fn create(
        &self,
        tx: &mut AnyTransaction<'_>,
        id: Ulid,
        account: NewAccount,
    ) -> impl Future<Output = laravel::Result<UserData>> + Send;

    /// Returns the approved page of active accounts in ascending ID order.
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

#[cfg(test)]
mockall::mock! {
    /// Supplies pages of users for HTTP tests.
    #[derive(Debug)]
    pub(super) UsersRepository {
        /// Supplies the result of inserting a user account.
        pub(super) fn insert(&self, account: NewAccount) -> laravel::Result<UserData>;

        /// Supplies a page of test rows independent of the database cursor's lifetime.
        pub(super) fn page(&self, page: u64) -> laravel::Result<UsersPage<'static>>;
    }
}

#[cfg(test)]
impl UsersRepository for MockUsersRepository {
    fn create(
        &self,
        _: &mut AnyTransaction<'_>,
        _: Ulid,
        account: NewAccount,
    ) -> impl Future<Output = laravel::Result<UserData>> + Send {
        std::future::ready(self.insert(account))
    }

    fn list<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        _: &'tx mut AnyTransaction<'_>,
    ) -> impl Future<Output = laravel::Result<UsersPage<'tx>>> + Send {
        std::future::ready(self.page(permit.query.page()))
    }
}
