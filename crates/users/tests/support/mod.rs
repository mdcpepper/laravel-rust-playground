//! HTTP fixtures for listing users.

use laravel::{
    Application,
    db::{self, values},
    foundation::ApplicationBuilder,
    str::Ulid,
    testing::{TestRequest, TestResponse as ActorAuth},
};
use roles::RolesServiceProvider;
use users::{ListUsers, User, UsersServiceProvider, configure_session_auth};

use crate::accounts::Account;

mod actor;
pub(super) use actor::with_actor;

/// Restores the account through the session guard on the actor route.
fn authenticate(request: TestRequest, auth: &ActorAuth) -> TestRequest {
    request.with_cookies_from(auth)
}

/// Boots the domain providers with database sessions.
pub(super) fn domain_app() -> Application {
    configure().create()
}

/// Runs the listing tests with committed fixtures visible to the revoking session.
pub(super) fn revocation_app() -> Application {
    configure().seed_once(revocation_reader).create()
}

/// Exact address of the reader committed by the revocation seeder.
pub(super) const REVOCATION_READER: &str = "revocation-reader@example.test";

/// Supplies the other half of each grant so each test revokes exactly the row it committed.
///
/// # Errors
///
/// Returns an error if the account, roles or partial grants cannot be stored.
#[db::seeder]
async fn revocation_reader() -> laravel::Result<()> {
    let reader = Account::verified().email(REVOCATION_READER).create().await?;

    for key in ["auditor", "archivist"] {
        db::table("roles").insert(values! { key: key, name: key }).await?;
    }

    db::table("role_permissions")
        .insert(values! { role: "auditor", permission: ListUsers::PERMISSION.key() })
        .await?;

    db::table("user_roles")
        .insert(values! { user_id: reader.id, role: "archivist" })
        .await?;

    Ok(())
}

/// Configures the domain providers, session guard and actor fixture.
fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(UsersServiceProvider::default());
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(configure_session_auth)
        .refresh_database()
        .with_env("SESSION_DRIVER", "database")
        .with_env("CACHE_STORE", "memory")
        .with_routing(|routing, _| {
            routing.api(actor::routes);
        })
}

/// Creates a host-defined role without permissions and assigns it to the test account.
///
/// # Errors
///
/// Returns a database error if creating or assigning the role fails.
pub(super) async fn assign_new_role(user_id: Ulid, role: &str) -> laravel::Result<()> {
    db::table("roles").insert(values! { key: role, name: role }).await?;

    db::table("user_roles")
        .insert(values! { user_id: user_id, role: role })
        .await?;

    Ok(())
}
