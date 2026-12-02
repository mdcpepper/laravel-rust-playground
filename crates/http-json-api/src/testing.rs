//! Application builders for HTTP feature tests.

use laravel::Application;
use laravel::foundation::ApplicationBuilder;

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
