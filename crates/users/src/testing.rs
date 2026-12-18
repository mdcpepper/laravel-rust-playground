//! Application configuration shared by the resource tests.

use laravel::{
    Application,
    auth::Authenticatable,
    db,
    foundation::{ApplicationBuilder, ServiceProvider},
    testing::TestRequest,
};
use roles::RolesServiceProvider;

use crate::{
    ListUsers, User, UsersServiceProvider, configure_session_auth,
    provider::Provider,
    repository::{
        DatabaseInvitationRepository, DatabaseUsersRepository, MockInvitationRepository, MockUsersRepository,
    },
};

#[path = "../tests/support/actor.rs"]
mod actor;
pub(crate) use crate::repository::authentication::verified_user;
pub(crate) use actor::with_actor;

/// Unit tests can exercise an account visible only in the caller's uncommitted transaction.
type ActorAuth = User;

/// Supplies the guard identity directly when a separate login cannot read that account.
fn authenticate(request: TestRequest, auth: &ActorAuth) -> TestRequest {
    request.acting_as(auth)
}

#[path = "../../../tests/support/database_url.rs"]
mod connection;

/// Builds the users application with session authentication for request tests.
pub(crate) fn users_app() -> Application {
    users_app_with(UsersServiceProvider::default())
}

/// Migrates the account timestamps with millisecond precision.
pub(crate) fn millisecond_users_app() -> Application {
    users_builder(UsersServiceProvider::default())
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
    users_builder(provider)
        .refresh_database()
        .seed_once(reader_role)
        .create()
}

/// Opens the leased database without the test harness's surrounding transaction.
pub(crate) async fn independent_users_app() -> laravel::Result<Application> {
    let url = connection::database_url().await?;
    // Commit the lease marker deletion so Laravel rebuilds this database before reusing it.
    db::query!("COMMIT").statement().await?;
    Ok(users_builder(UsersServiceProvider::default())
        .with_env("DATABASE_URL", url)
        .create())
}

/// Configures the package host shared by transaction and request tests.
fn users_builder(provider: impl ServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(provider);
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(configure_session_auth)
        .with_routing(|routing, _| {
            routing.api(actor::routes);
        })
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
