//! Application configuration shared by the resource tests.

#[path = "../tests/common/host/mod.rs"]
mod host;

use laravel::{Application, auth::Authenticatable, db, foundation::ServiceProvider, testing::MakesHttpRequests};

use roles::ActingUser;

use crate::{
    ListUsers, User, UsersServiceProvider, configure_session_auth,
    provider::Provider,
    repository::{
        DatabaseInvitationRepository, DatabaseUsersRepository, MockInvitationRepository, MockUsersRepository,
    },
};

pub(crate) use crate::repository::authentication::verified_user;

/// Builds the users application with session authentication for request tests.
pub(crate) fn users_app() -> Application {
    users_app_with(UsersServiceProvider::default())
}

/// Migrates the account timestamps with millisecond precision.
pub(crate) fn millisecond_users_app() -> Application {
    host::authenticated(UsersServiceProvider::default())
        .with_env("DB_TIME_PRECISION", "3")
        .refresh_database()
        .create()
}

/// Uses a mock for account creation and listing.
pub(crate) fn mock_accounts_app() -> Application {
    users_app_with(Provider::<MockUsersRepository, DatabaseInvitationRepository>::default())
}

/// Uses real account writes so an invitation failure must roll them back.
pub(crate) fn mock_invitations_app() -> Application {
    users_app_with(Provider::<DatabaseUsersRepository, MockInvitationRepository>::default())
}

/// Installs the users provider with real authentication and grants.
fn users_app_with(provider: impl ServiceProvider) -> Application {
    host::authenticated(provider)
        .refresh_database()
        .seed_once(reader_role)
        .create()
}

/// Opens the leased database without the test harness's surrounding transaction.
pub(crate) async fn independent_users_app() -> laravel::Result<Application> {
    let url = test_postgres::database_url().await?;

    // Commit the lease marker deletion so Laravel rebuilds this database before reusing it.
    db::query!("COMMIT").statement().await?;

    Ok(host::authenticated(UsersServiceProvider::default())
        .with_env("DATABASE_URL", url)
        .create())
}

/// Supplies the guard identity directly so the request can use an uncommitted account.
///
/// # Errors
///
/// Returns the exercise error or a channel error if the handler sent no result.
///
/// # Panics
///
/// Panics if the actor request fails or an assertion in the exercise fails.
pub(crate) async fn with_actor<T: Send + 'static, F: Future<Output = laravel::Result<T>> + Send + 'static>(
    app: &Application,
    user: &User,
    run: impl FnOnce(Application, ActingUser<User>) -> F + Send + 'static,
) -> laravel::Result<T> {
    host::exercise(app, app.get("/api/test/actor").acting_as(user), run).await
}

/// Supplies the listing role used by this test host.
#[db::seeder]
async fn reader_role() -> laravel::Result<()> {
    db::table("roles")
        .insert(db::values! { key: "reader", name: "reader" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "reader", permission: ListUsers::PERMISSION.key() })
        .await?;

    Ok(())
}

/// Assigns the test host's listing role to an account.
pub(crate) async fn assign_reader(user: &User) -> laravel::Result<()> {
    db::table("user_roles")
        .insert(db::values! { user_id: user.auth_id(), role: "reader" })
        .await?;

    Ok(())
}
