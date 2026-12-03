//! HTTP fixtures for the user directory suite.

use laravel::{
    Application,
    auth::Auth,
    db::{self, values},
    foundation::ApplicationBuilder,
    hash::Password,
    model::Users,
};
use roles::{Role, RolesServiceProvider};
use users::{User, UsersServiceProvider};

/// Boots the domain providers with database sessions and a test login route.
pub(super) fn domain_app() -> Application {
    configure().create()
}

/// Boots the directory tests with committed fixtures visible to the revoking session.
pub(super) fn revocation_app() -> Application {
    configure().seed_once(revocation_roles).create()
}

/// Supplies the other half of each grant so each test revokes exactly the row it committed.
#[db::seeder]
async fn revocation_roles() -> laravel::Result<()> {
    let reader = User::factory().create().await?;

    for key in ["auditor", "archivist"] {
        db::table("roles").insert(values! { key: key }).await?;
    }

    db::table("role_permissions")
        .insert(values! { role: "auditor", permission: roles::Permission::ListUsers.key() })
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
            providers.add(UsersServiceProvider);
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(|auth, _| {
            auth.session::<Users<User>>();
        })
        .refresh_database()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    auth.attempt("reader@example.com", &Password::from("password")).await?;

                    Ok(())
                });
            });
        })
}

/// Provisions initial role assignments in the isolated test database.
///
/// # Errors
///
/// Returns the database error if inserting the assignments fails.
pub(super) async fn with_roles(user: &User, roles: &[Role]) -> laravel::Result<()> {
    let rows = roles
        .iter()
        .map(|role| values! { user_id: user.id, role: *role })
        .collect::<Vec<_>>();

    db::table("user_roles").insert(rows).await?;

    Ok(())
}
