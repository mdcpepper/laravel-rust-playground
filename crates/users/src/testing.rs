//! Application configuration shared by the resource tests.

use laravel::{Application, db, foundation::ServiceProvider};
use roles::RolesServiceProvider;

use crate::{
    ListUsers, User, UsersServiceProvider,
    actions::{issue_invitation, list_users},
    configure_session_auth,
    provider::Provider,
    repository::{
        DatabaseInvitationRepository, DatabaseUsersRepository, MockInvitationRepository, MockUsersRepository,
    },
    service::Service,
};

#[path = "../tests/support/actor.rs"]
mod actor;
pub(crate) use actor::with_actor;

/// Uses controlled account results and real invitation storage.
pub(crate) type MockAccounts = Service<MockUsersRepository, DatabaseInvitationRepository>;

/// Uses real accounts and controlled invitation storage.
pub(crate) type MockInvitations = Service<DatabaseUsersRepository, MockInvitationRepository>;

/// Lists accounts through the mock directory repository.
pub(crate) type MockListUsers = list_users::Action<MockUsersRepository>;

/// Reserves real accounts and controls the invitation write.
pub(crate) type MockIssueInvitation = issue_invitation::Action<DatabaseUsersRepository, MockInvitationRepository>;

/// Builds the users application with session authentication for request tests.
pub(crate) fn users_app() -> Application {
    users_app_with(UsersServiceProvider::default())
}

/// Uses a mock for account creation and listing.
pub(crate) fn mock_accounts_app() -> Application {
    users_app_with(Provider::<MockAccounts>::default())
}

/// Uses real account writes so an invitation failure must roll them back.
pub(crate) fn mock_invitations_app() -> Application {
    users_app_with(Provider::<MockInvitations>::default())
}

/// Installs the users provider with real authentication and grants.
fn users_app_with(provider: impl ServiceProvider) -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(provider);
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(configure_session_auth)
        .with_routing(|routing, _| {
            routing.web(actor::routes);
        })
        .refresh_database()
        .seed_once(reader_role)
        .create()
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
        .insert(db::values! { user_id: user.id, role: "reader" })
        .await?;

    Ok(())
}
