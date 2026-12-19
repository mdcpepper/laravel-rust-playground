//! Storage for accounts, session credentials, invitations and personal access tokens.
//!
//! This module follows the [workspace repository convention](../../check_data_access/index.html#where-queries-belong).
//! Keep queries in this module tree under `src/repository/`. Return account data
//! or domain results to callers and execute queries on the caller's transaction.
//!
//! The [token repository](AccessTokenRepository) takes an authenticated owner
//! for each write. A digest lookup returns the active account and scope keys.

mod access_tokens;
pub(super) mod authentication;
mod database;
mod invitations;
mod reservations;
pub mod seeders;

#[cfg(permit_privacy)]
mod permit_privacy;

#[cfg(test)]
use std::future;

pub(super) use access_tokens::{AccessTokenRepository, DatabaseAccessTokenRepository};
pub(super) use database::{DatabaseUsersRepository, timestamp};
#[cfg(test)]
pub(super) use invitations::MockDatabaseInvitationRepository as MockInvitationRepository;
pub use invitations::PendingDelivery;
pub(super) use invitations::{
    ClaimedDelivery, DatabaseInvitationRepository, DeliveryClaim, InvitationIssue, InvitationRepository, SentDelivery,
};

use laravel::db::Transaction;

use roles::ReadPermit;

use crate::{ListUsers, NewAccount, UserData, UsersPage};
pub(super) use reservations::ResendAuthorizedInvitation;

/// Whether signing in requires a successful invitation acceptance.
#[derive(Clone, Copy, Debug)]
pub enum AccountOrigin {
    /// A global account that can sign in before email verification.
    Registration,

    /// A reserved identity that cannot sign in until the invitation is accepted.
    Invitation,
}

/// Creates and lists user accounts.
pub trait UsersRepository: Send + Sync + 'static {
    /// Inserts the account with a fresh ULID.
    ///
    /// # Errors
    ///
    /// Returns an email field error for a duplicate address, or a storage or decoding error.
    fn create(
        &self,
        tx: &mut Transaction<'_>,
        origin: AccountOrigin,
        account: NewAccount,
    ) -> impl Future<Output = laravel::Result<UserData>> + Send;

    /// Returns the approved page of active accounts in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns a count error immediately. Row errors are yielded by the page.
    fn list<'tx>(
        &self,
        read: ReadPermit<'tx, '_, '_, ListUsers>,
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
        _: &mut Transaction<'_>,
        _: AccountOrigin,
        account: NewAccount,
    ) -> impl Future<Output = laravel::Result<UserData>> + Send {
        future::ready(self.insert(account))
    }

    fn list<'tx>(
        &self,
        read: ReadPermit<'tx, '_, '_, ListUsers>,
    ) -> impl Future<Output = laravel::Result<UsersPage<'tx>>> + Send {
        future::ready(read.into_parts().and_then(|(_, target)| self.page(target.page)))
    }
}
