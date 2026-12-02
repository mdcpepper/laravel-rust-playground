//! User accounts, their JSON directory, and the migrations for users and sessions.

pub mod handlers;
pub mod resources;
mod user;

use laravel::container::Registrar;
use laravel::cookie::EncryptCookies;
use laravel::foundation::ServiceProvider;
use laravel::session::StartSession;

pub use user::{User, UserFactory};

/// Registers the users API and the users and sessions migration.
#[derive(Debug)]
pub struct UsersServiceProvider;

impl ServiceProvider for UsersServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .get("/users", handlers::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
