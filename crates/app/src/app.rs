//! Application setup shared by the command-line entry point and tests.

use laravel::{Application, foundation::ApplicationBuilder};

use roles::RolesServiceProvider;
use users::{User, UsersServiceProvider, configure_session_auth};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Builds the shared configuration for the API, console commands and tests.
///
/// The users and roles providers register package migrations and mount
/// their routes under `/api`. They share one session guard and account model.
/// The host adds infrastructure migrations and a health check at `GET /up`.
///
/// Registration and invitation acceptance leave the caller signed out.
/// Send the email and password to [`POST /api/sessions`](users::http::handlers::sessions::store), then reuse the
/// returned cookie on protected routes. Session creation and cookie-authenticated
/// writes require `Sec-Fetch-Site: same-origin` or a matching CSRF token.
/// CLI clients can issue [scoped bearer tokens](users::access_tokens) over HTTPS.
pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_providers(|providers| {
            providers.add(api_docs::ApiDocsServiceProvider);
            providers.add(UsersServiceProvider::default());
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_migrations(migrations())
        .with_schema(laravel::db::schema!("database/schema"))
        .with_seeders(|seeders, _| {
            seeders.discover("users");
        })
        .with_commands(|commands, _| {
            commands.discover("roles");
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
