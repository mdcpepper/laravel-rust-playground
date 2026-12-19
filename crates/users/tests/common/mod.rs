//! Test hosts for account storage and the user directory.

mod host;

use laravel::{
    Application,
    db::{self, values},
    foundation::ApplicationBuilder,
    str::Ulid,
    testing::{MakesHttpRequests, TestResponse},
};

use roles::ActingUser;
use users::{ListUsers, User, UsersServiceProvider, configure_session_auth};

use test_accounts::Account;

/// Boots the account schema without the directory test routes.
pub fn accounts_app() -> Application {
    host::configure(UsersServiceProvider::default())
        .refresh_database()
        .create()
}

/// Boots the domain providers with database sessions.
pub fn create() -> Application {
    configure().create()
}

/// Runs the listing tests with committed fixtures visible to the revoking session.
pub fn revocation_app() -> Application {
    configure().seed_once(revocation_reader).create()
}

/// Exact address of the reader committed by the revocation seeder.
pub const REVOCATION_READER: &str = "revocation-reader@example.test";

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
    host::authenticated(UsersServiceProvider::default())
        .refresh_database()
        .with_env("SESSION_DRIVER", "database")
        .with_env("CACHE_STORE", "memory")
}

/// Creates a host-defined role without permissions and assigns it to the test account.
///
/// # Errors
///
/// Returns a database error if creating or assigning the role fails.
pub async fn assign_new_role(user_id: Ulid, role: &str) -> laravel::Result<()> {
    db::table("roles").insert(values! { key: role, name: role }).await?;

    db::table("user_roles")
        .insert(values! { user_id: user_id, role: role })
        .await?;

    Ok(())
}

/// Restores the user through the session guard using the login response cookies.
///
/// # Errors
///
/// Returns the exercise error or a channel error if the handler sent no result.
///
/// # Panics
///
/// Panics if the actor request fails or an assertion in the exercise fails.
pub async fn with_actor<T: Send + 'static, F: Future<Output = laravel::Result<T>> + Send + 'static>(
    app: &Application,
    login: &TestResponse,
    run: impl FnOnce(Application, ActingUser<User>) -> F + Send + 'static,
) -> laravel::Result<T> {
    host::exercise(app, app.get("/api/test/actor").with_cookies_from(login), run).await
}
