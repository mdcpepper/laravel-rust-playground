//! Database-backed sessions for application feature tests.

use laravel::Application;

/// Boots the production routes with the database session driver.
pub fn session_app() -> Application {
    super::configure().with_env("SESSION_DRIVER", "database").create()
}
