//! User accounts, their JSON directory, and the migrations for users and sessions.

mod data;
pub mod handlers;
mod repository;
pub mod resources;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod service;
mod user;

use std::sync::Arc;

use laravel::container::Registrar;
use laravel::cookie::EncryptCookies;
use laravel::foundation::ServiceProvider;
use laravel::session::StartSession;

pub use data::{UserData, UserEmail, UserName, UsersPage};
pub use service::UsersService;
pub use user::{User, UserFactory};

/// Registers the users API and the users and sessions migration.
#[derive(Debug, Default)]
pub struct UsersServiceProvider {
    service: Arc<UsersService>,
}

impl ServiceProvider for UsersServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance_as(Arc::clone(&self.service));
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .get("/users", handlers::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
