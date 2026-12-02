//! User accounts, their JSON directory, and the migrations for users and sessions.

mod data;
pub mod handlers;
pub mod repository;
pub mod resources;
mod user;

use std::sync::Arc;

use laravel::container::Registrar;
use laravel::cookie::EncryptCookies;
use laravel::foundation::ServiceProvider;
use laravel::session::StartSession;

pub use data::{UserData, UserEmail, UserName};
use repository::{DatabaseUsersRepository, UsersRepository};
pub use user::{User, UserFactory};

/// Registers the users API and the users and sessions migration.
#[derive(Debug)]
pub struct UsersServiceProvider<R = DatabaseUsersRepository> {
    repository: Arc<R>,
}

impl<R: UsersRepository> UsersServiceProvider<R> {
    /// Serves the user directory from the supplied repository.
    pub fn new(repository: R) -> Self {
        Self {
            repository: Arc::new(repository),
        }
    }
}

impl Default for UsersServiceProvider<DatabaseUsersRepository> {
    fn default() -> Self {
        Self::new(DatabaseUsersRepository)
    }
}

impl<R: UsersRepository + Send + Sync + 'static> ServiceProvider for UsersServiceProvider<R> {
    fn register(&self, app: &mut Registrar) {
        app.instance_as(Arc::clone(&self.repository));
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .get("/users", handlers::index::<R>)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
