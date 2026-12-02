//! Application setup shared by the command-line entry point and tests.

use laravel::foundation::ApplicationBuilder;
use laravel::{Application, inertia, model};
use roles::RolesServiceProvider;
use users::{User, UsersServiceProvider};

use crate::http::middleware::{HandleInertiaRequests, example_middleware};
use crate::routes;

/// Configures the users and roles services, database, authentication, routes, and web middleware.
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
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::web::routes)
                .api(routes::api::routes)
                .channels(routes::channels::routes)
                .health("/up");
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(inertia::middleware(HandleInertiaRequests))
                    .append(example_middleware);
            });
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
