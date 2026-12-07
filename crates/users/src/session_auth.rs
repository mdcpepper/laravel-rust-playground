//! Laravel's session guard adapter for user accounts.

use laravel::{
    auth::{AuthConfig, UserProvider},
    config::Config,
    hash::PasswordHash,
    str::Ulid,
};

use crate::{User, repository::authentication};

/// Supplies active accounts to the session guard and persists its credential updates.
///
/// Both lookups apply the same [eligibility rule](User). A session ID for a
/// pending account resolves to no user, even if the account has credentials.
#[derive(Debug)]
pub(super) struct SessionUserProvider;

/// Configures the session guard to load active accounts through the users provider.
pub fn configure_session_auth(auth: &mut AuthConfig, _: &Config) {
    auth.session::<SessionUserProvider>();
}

impl UserProvider for SessionUserProvider {
    type User = User;

    async fn find(&self, id: &Ulid) -> laravel::Result<Option<User>> {
        authentication::find_session_user(*id).await
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        authentication::find_login_user(email).await
    }

    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        authentication::update_password(user.id, password).await
    }

    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        authentication::update_remember_token(user.id, token).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{
        auth::{RememberToken, UserProvider},
        hash::PasswordHash,
        model::FillValue,
        testing::prelude::*,
    };

    use crate::{AccountPassword, User, UserFactory, testing::users_app};

    use super::SessionUserProvider;

    /// The private guard adapter persists password hashes and remember tokens for its account.
    #[laravel::test(app = users_app)]
    async fn the_session_provider_persists_its_credential_updates(app: Application) -> laravel::Result<()> {
        app.freeze_second();

        let user = User::factory().create().await?;
        let provider = app.resolve::<SessionUserProvider>().await;
        let password = "replacement password";

        app.travel(1.minutes());

        let hash = FillValue::<PasswordHash>::fill(AccountPassword::from(password)).await?;

        provider.update_password(&user, &hash).await?;

        let password_changed_at = laravel::now().timestamp();

        app.travel(1.minutes());

        provider.update_remember_token(&user, "replacement-token").await?;

        let saved = provider
            .find_for_login(&user.email)
            .await?
            .ok_or_else(|| laravel::Error::msg("expected the active login account"))?;

        assert_eq!(saved.id, user.id);

        assert_eq!(saved.updated_at, password_changed_at);

        assert_eq!(
            saved.remember_token.as_ref().map(RememberToken::as_str),
            Some("replacement-token")
        );

        assert!(
            AccountPassword::from(password)
                .matches(Some(saved.password.clone()))
                .await?
        );

        assert!(
            !AccountPassword::from(UserFactory::PASSWORD)
                .matches(Some(saved.password))
                .await?
        );

        Ok(())
    }
}
