//! User accounts and directory access.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod authorization;
mod data;
pub mod http;
mod repository;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod service;
#[cfg(test)]
mod testing;
mod user;

use std::sync::Arc;

use laravel::{container::Registrar, cookie::EncryptCookies, foundation::ServiceProvider, session::StartSession};

pub use authorization::{ListUsers, ListUsersPermit};
pub use data::{UserData, UserEmail, UserName, UsersPage};
pub use service::UsersService;
pub use user::{User, UserFactory, UserPolicy};

/// Registers the directory service, its read endpoint, and the user and session tables.
#[derive(Debug, Default)]
pub struct UsersServiceProvider {
    /// Directory service shared by the user handlers.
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
                .middleware(StartSession)
                .middleware(roles::load_user_roles::<User>());
        });
    }
}
