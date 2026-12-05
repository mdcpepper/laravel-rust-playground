//! HTTP fixtures for listing users.

use laravel::{
    Application,
    auth::Auth,
    db::{self, values},
    foundation::ApplicationBuilder,
};
use roles::RolesServiceProvider;
use users::{AccountPassword, ListUsers, User, UserFactory, UsersServiceProvider, configure_session_auth};

mod actor;
pub(super) use actor::acting_user;

/// Boots the domain providers with database sessions and a test login route.
pub(super) fn domain_app() -> Application {
    configure().create()
}

/// Runs the listing tests with committed fixtures visible to the revoking session.
pub(super) fn revocation_app() -> Application {
    configure().seed_once(revocation_roles).create()
}

/// Supplies the other half of each grant so each test revokes exactly the row it committed.
#[db::seeder]
async fn revocation_roles() -> laravel::Result<()> {
    let reader = User::factory().create().await?;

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

/// Configures the providers, session guard, and test login route.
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
        .with_routing(|routing, _| {
            routing.web(actor::routes);
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    User::sign_in(
                        &auth,
                        "reader@example.com",
                        AccountPassword::from(UserFactory::PASSWORD),
                    )
                    .await
                });
            });
        })
}

/// Creates a host-defined role without permissions and assigns it to the test account.
///
/// # Errors
///
/// Returns a database error if creating or assigning the role fails.
pub(super) async fn assign_new_role(user: &User, role: &str) -> laravel::Result<()> {
    db::table("roles").insert(values! { key: role, name: role }).await?;
    db::table("user_roles")
        .insert(values! { user_id: user.id, role: role })
        .await?;

    Ok(())
}
