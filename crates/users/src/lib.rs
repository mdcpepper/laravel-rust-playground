//! User accounts, their JSON directory, and the migrations for users and sessions.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
mod repository;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod service;
mod user;

use std::sync::Arc;

use laravel::{container::Registrar, cookie::EncryptCookies, foundation::ServiceProvider, session::StartSession};

pub use data::{UserData, UserEmail, UserName, UsersPage};
pub use service::UsersService;
pub use user::{User, UserFactory};

/// Registers the users API and the users and sessions migration.
#[derive(Debug, Default)]
pub struct UsersServiceProvider {
    /// Directory service shared by handlers resolved from the application container.
    service: Arc<UsersService>,
}

impl ServiceProvider for UsersServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance_as(Arc::clone(&self.service));
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .get("/users", http::handlers::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
