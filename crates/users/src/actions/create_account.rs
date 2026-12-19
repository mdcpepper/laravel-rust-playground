//! Creating an unverified account with a prepared credential.

use laravel::db::Transaction;

use crate::{
    NewAccount, UserData,
    repository::{AccountOrigin, DatabaseUsersRepository, UsersRepository},
};

/// Inserts accounts through the selected users repository. Session authentication
/// uses its own credential provider, installed by [`configure_session_auth`](crate::configure_session_auth).
///
/// ```compile_fail,E0277
/// use laravel::auth::UserProvider;
/// use users::{CreateAccountAction, User};
/// fn session_provider<P: UserProvider<User = User>>() {}
/// session_provider::<CreateAccountAction>();
/// ```
#[derive(Debug, Default)]
pub struct CreateAccountAction<R = DatabaseUsersRepository> {
    /// Storage for account creation.
    users: R,
}

impl<R: UsersRepository> CreateAccountAction<R> {
    /// Inserts an unverified account in the caller's transaction.
    ///
    /// The caller supplies validated account details and a prepared credential.
    /// An expired reservation is released in the same transaction.
    /// The insert assigns a fresh ULID and grants no roles.
    ///
    /// # Errors
    ///
    /// Returns an `email` validation error for an equivalent address, or a storage error.
    pub async fn execute(&self, tx: &mut Transaction<'_>, account: NewAccount) -> laravel::Result<UserData> {
        self.users.create(tx, AccountOrigin::Registration, account).await
    }
}
