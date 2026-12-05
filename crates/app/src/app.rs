//! Application setup shared by the command-line entry point and tests.

use laravel::{Application, foundation::ApplicationBuilder};

use roles::RolesServiceProvider;
use users::{User, UsersServiceProvider, configure_session_auth};

/// Configures the users and roles services, database, authentication, and health route.
pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_providers(|providers| {
            providers.add(UsersServiceProvider::default());
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_migrations(laravel::db::migrations!("database/migrations"))
        .with_schema(laravel::db::schema!("database/schema"))
        .with_seeders(|seeders, _| {
            seeders.discover("users");
        })
        .with_auth(configure_session_auth)
        .with_routing(|routing, _| {
            routing.health("/up");
        })
}

/// Builds the application with its registered services and routes.
///
/// # Panics
///
/// Panics if the application fails its startup checks.
pub fn create() -> Application {
    configure().create()
}
