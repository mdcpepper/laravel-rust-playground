//! Storage for user accounts.

pub(super) mod authentication;
mod database;
mod invitations;

pub(crate) use invitations::InvitationRepository;
#[cfg(test)]
pub(crate) use invitations::MockInvitationRepository;

use laravel::{db::AnyTransaction, str::Ulid};
use roles::Permit;

use crate::{ListUsers, NewAccount, UserData, UsersPage};

/// Selects the user account store.
#[derive(Debug, Default)]
pub(super) enum Repository {
    /// Stores accounts in the application's database.
    #[default]
    Database,

    /// Supplies controlled results for service consumers in tests.
    #[cfg(test)]
    Mock(MockUsersRepository),
}

/// Creates and lists user accounts.
pub(super) trait UsersRepository {
    /// Inserts the account, returning an email field error for a duplicate address.
    fn create(
        &self,
        tx: &mut AnyTransaction<'_>,
        id: Ulid,
        account: NewAccount,
    ) -> impl Future<Output = laravel::Result<UserData>> + Send;

    /// Returns the approved page of users in ascending ID order.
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

impl UsersRepository for Repository {
    async fn create(&self, tx: &mut AnyTransaction<'_>, id: Ulid, account: NewAccount) -> laravel::Result<UserData> {
        match self {
            Self::Database => database::DatabaseUsersRepository.create(tx, id, account).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.create(tx, id, account).await,
        }
    }

    async fn list<'tx>(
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
