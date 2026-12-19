//! Registering a guest's unverified account.

use laravel::db::Transaction;

use crate::{
    HashedAccountPassword, NewAccount, UserData, UserEmail, UserName,
    repository::{AccountOrigin, DatabaseUsersRepository, UsersRepository},
};

/// Creates a roleless account through the selected users repository.
#[derive(Debug, Default)]
pub struct RegisterUserAction<R = DatabaseUsersRepository> {
    /// Storage for user accounts.
    users: R,
}

impl<R: UsersRepository> RegisterUserAction<R> {
    /// Inserts the validated account details in the caller's transaction.
    ///
    /// # Errors
    ///
    /// Returns an email field error for a duplicate address, or a storage error.
    pub async fn execute(
        &self,
        tx: &mut Transaction<'_>,
        name: UserName,
        email: UserEmail,
        password: HashedAccountPassword,
    ) -> laravel::Result<UserData> {
        let account = NewAccount {
            name,
            email,
            password: password.0,
        };

        self.users.create(tx, AccountOrigin::Registration, account).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{prelude::route, testing::prelude::*};

    use test_accounts::PASSWORD;

    use crate::{
        http::handlers::registrations::Registrations, repository::MockUsersRepository, testing::mock_accounts_app,
    };

    use super::RegisterUserAction;

    /// A failed registration propagates the storage error and leaves no account.
    #[laravel::test(app = mock_accounts_app)]
    async fn registration_propagates_an_account_storage_error(app: Application) -> laravel::Result<()> {
        let failure = "Account storage unavailable";

        let mut repository = MockUsersRepository::new();

        repository
            .expect_insert()
            .once()
            .return_once(move |_| Err(laravel::Error::msg(failure)));

        app.swap(RegisterUserAction { users: repository });

        app.post(route!(Registrations::store::<MockUsersRepository>)?)
            .json(json!({ "name": "Guest", "email": "guest@example.test", "password": PASSWORD }))
            .await
            .assert_status(500)
            .assert_json_path("message", failure);

        app.assert_database_empty("users").await;

        Ok(())
    }
}
