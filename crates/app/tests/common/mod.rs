//! Application builders for HTTP feature tests.
//!
//! `#[laravel::test(app = common::create)]` uses [`create`]. Custom hosts can extend [`configure`]
//! to change drivers while retaining the same PostgreSQL container and database isolation.

mod inviters;
pub mod locks;
pub mod postgres;
mod roles;
mod sessions;
mod tenants;

pub use inviters::inviter;
pub use roles::assign_role;
pub use sessions::session_app;
pub use tenants::TwoTenants;

use laravel::{Application, foundation::ApplicationBuilder};

/// Builds a fresh test application with an isolated PostgreSQL database.
///
/// # Panics
///
/// Panics if Docker cannot start PostgreSQL or the application fails its startup checks.
pub fn create() -> Application {
    configure().create()
}

/// Configures database refreshes and test drivers for sessions, queues, and other services.
///
/// # Panics
///
/// Panics if Docker cannot start the PostgreSQL test container.
pub fn configure() -> ApplicationBuilder {
    test_postgres::configure(app::configure().for_testing(env!("CARGO_MANIFEST_DIR")))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("BCRYPT_ROUNDS", "4"),
            ("BROADCAST_CONNECTION", "discard"),
            ("CACHE_STORE", "memory"),
            ("FEATURE_STORE", "memory"),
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
