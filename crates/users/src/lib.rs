//! User account creation and listing.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
pub mod invitations;
mod password;
mod repository;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
mod service;
mod session_auth;

#[cfg(test)]
mod testing;
mod user;

use http::middleware::GuestAttemptLimit;
use laravel::{
    config::{Config, Env},
    container::Registrar,
    cookie::EncryptCookies,
    foundation::ServiceProvider,
    session::StartSession,
};

pub use data::{NewAccount, UserData, UserEmail, UserName, UsersPage};
pub use invitations::InviteUsers;
pub use password::AccountPassword;
pub use service::UsersService;
pub use session_auth::configure_session_auth;
pub use user::{ApprovedUsersPage, ListUsers, User, UserFactory, UserPolicy};

/// Registers account routes and storage, including the user and session tables.
#[derive(Debug, Default)]
pub struct UsersServiceProvider;

impl ServiceProvider for UsersServiceProvider {
    fn config(&self, config: &mut Config, _: &Env) {
        ListUsers::PERMISSION.register(config);
        InviteUsers::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(UsersService::default());
        app.instance(session_auth::SessionUserProvider);

        app.migrations().add(laravel::db::migrations!("database/migrations"));

        app.routing().api(|route| {
            route
                .post("/invitations/accept", http::handlers::invitation_acceptances::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::INVITATION_ACCEPTANCE);

            route
                .post("/register", http::handlers::registrations::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(GuestAttemptLimit::REGISTRATION);

            route
                .post("/invitations", http::handlers::invitations::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(laravel::http::middleware::PreventRequestForgery::new());

            route
                .get("/users", http::handlers::index)
                .middleware(EncryptCookies::default())
                .middleware(StartSession);
        });
    }
}
