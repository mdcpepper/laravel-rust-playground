//! Database-backed sessions for application feature tests.

use laravel::Application;

/// Boots the production routes with the database session driver.
pub(super) fn session_app() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .create()
}
