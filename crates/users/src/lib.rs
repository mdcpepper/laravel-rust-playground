//! User accounts and listing users.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
mod password;
mod repository;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod service;
#[cfg(test)]
mod testing;
mod user;

use laravel::{
    config::{Config, Env},
    container::Registrar,
    cookie::EncryptCookies,
    foundation::ServiceProvider,
    session::StartSession,
};

pub use data::{NewAccount, UserData, UserEmail, UserName, UsersPage};
pub use password::AccountPassword;
pub use service::UsersService;
pub use user::{ApprovedUsersPage, ListUsers, User, UserFactory, UserPolicy};

/// Registers the service and endpoint for listing users, along with the user and session tables.
#[derive(Debug, Default)]
pub struct UsersServiceProvider;

impl ServiceProvider for UsersServiceProvider {
    fn config(&self, config: &mut Config, _: &Env) {
        ListUsers::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(UsersService::default());
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .get("/users", http::handlers::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
