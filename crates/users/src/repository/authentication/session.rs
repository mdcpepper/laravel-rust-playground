//! Laravel's session guard adapter for user accounts.

use laravel::{
    auth::{AuthConfig, UserProvider},
    config::Config,
    container::Registrar,
    db,
    hash::PasswordHash,
    str::Ulid,
};

use super::User;

/// Supplies active accounts to the session guard and persists its credential updates.
///
/// Both lookups apply the same [eligibility rule](User). A session ID for a
/// pending account resolves to no user, even if the account has credentials.
#[derive(Debug)]
struct SessionUserProvider;

/// Registers the concrete writer without exposing its type to other modules.
pub(crate) fn register_session_provider(app: &mut Registrar) {
    app.instance(SessionUserProvider);
}

/// Configures the session guard to load active accounts through the users provider.
pub fn configure_session_auth(auth: &mut AuthConfig, _: &Config) {
    auth.session::<SessionUserProvider>();
}

impl UserProvider for SessionUserProvider {
    type User = User;

    async fn find(&self, id: &Ulid) -> laravel::Result<Option<User>> {
        db::transaction(async |tx| super::find_active_user_in(tx, *id).await).await
    }

    async fn find_for_login(&self, email: &str) -> laravel::Result<Option<User>> {
        super::find_login_user(email).await
    }

    async fn update_password(&self, user: &User, password: &PasswordHash) -> laravel::Result<()> {
        super::update_password(user, password).await
    }

    async fn update_remember_token(&self, user: &User, token: &str) -> laravel::Result<()> {
        super::update_remember_token(user, token).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{
        auth::{Authenticatable, UserProvider},
        db,
        hash::PasswordHash,
        model::FillValue,
        testing::prelude::*,
    };

    use crate::{
        AccountPassword,
        accounts::{Account, PASSWORD},
        testing::users_app,
    };

    use super::SessionUserProvider;

    /// The private guard adapter persists password hashes and remember tokens for its account.
    #[laravel::test(app = users_app)]
    async fn the_session_provider_persists_its_credential_updates(app: Application) -> laravel::Result<()> {
        app.freeze_second();

        let account = Account::verified().create().await?;
        let provider = app.resolve::<SessionUserProvider>().await;
        let user = provider
            .find(&account.id)
            .await?
            .ok_or_else(|| laravel::Error::msg("expected the active session account"))?;
        let password = "replacement password";

        app.travel(1.minutes());

        let hash = FillValue::<PasswordHash>::fill(AccountPassword::from(password)).await?;

        provider.update_password(&user, &hash).await?;

        let password_changed_at = laravel::now().timestamp();

        app.travel(1.minutes());

        provider.update_remember_token(&user, "replacement-token").await?;

        let saved = provider
            .find_for_login(&account.email)
            .await?
            .ok_or_else(|| laravel::Error::msg("expected the active login account"))?;

        assert_eq!(saved.auth_id(), account.id);
        let updated_at = db::table("users")
            .filter(db::col("id").eq(account.id))
            .value::<laravel::time::Timestamp>("updated_at")
            .await?;
        assert_eq!(updated_at, Some(password_changed_at));
        assert!(matches!(saved.remember_token(), Some("replacement-token")));
        assert!(
            AccountPassword::from(password)
                .matches(saved.auth_password().cloned())
                .await?
        );
        assert!(
            !AccountPassword::from(PASSWORD)
                .matches(saved.auth_password().cloned())
                .await?
        );

        let debug = format!("{saved:?}");
        assert!(!debug.contains(hash.as_str()));
        assert!(!debug.contains("replacement-token"));

        Ok(())
    }
}
