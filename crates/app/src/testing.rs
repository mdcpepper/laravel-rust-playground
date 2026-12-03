//! Application builders for HTTP feature tests.

use laravel::{
    Application,
    auth::Auth,
    db::{self, values},
    foundation::ApplicationBuilder,
    hash::Password,
};
use roles::Role;
use users::User;

/// Builds a fresh application from `.env.testing` or `.env` with the overrides from [`configure`].
///
/// # Panics
///
/// Panics if the test application fails its startup checks.
pub fn create() -> Application {
    configure().create()
}

/// Configures database refreshes and test drivers for sessions, queues, and other services.
pub fn configure() -> ApplicationBuilder {
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("BCRYPT_ROUNDS", "4"),
            ("BROADCAST_CONNECTION", "discard"),
            ("CACHE_STORE", "memory"),
            ("FEATURE_STORE", "memory"),
            ("INERTIA_SSR", "false"),
            ("MAIL_MAILER", "log"),
            ("OTEL_SDK_DISABLED", "true"),
            ("QUEUE_CONNECTION", "sync"),
            ("SEARCH_ENGINE", "database"),
            ("SESSION_DRIVER", "memory"),
            ("SMS_SENDER", "log"),
            ("WORKFLOW_STORE", "memory"),
        ])
        .refresh_database()
}

/// Provisions initial role assignments in the isolated test database.
///
/// # Errors
///
/// Returns the database error if inserting the assignments fails.
pub async fn with_roles(user: &User, roles: &[Role]) -> laravel::Result<()> {
    let rows = roles
        .iter()
        .map(|role| values! { user_id: user.id, role: *role })
        .collect::<Vec<_>>();
    db::table("user_roles").insert(rows).await?;
    Ok(())
}

/// Adds a session login route for exercising API requests with real cookies.
///
/// # Panics
///
/// Panics if the test application fails its startup checks.
pub fn app_with_login() -> Application {
    configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    auth.attempt("reader@example.com", &Password::from("password")).await?;
                    Ok(())
                });
            });
        })
        .create()
}
