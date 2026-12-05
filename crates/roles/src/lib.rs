//! Role assignments and authorization based on the signed-in account's roles.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
mod permit;
mod repository;
mod service;
#[cfg(test)]
mod testing;

use laravel::{
    auth::Authenticatable,
    config::{Config, Env},
    container::Registrar,
    cookie::EncryptCookies,
    foundation::ServiceProvider,
    http::middleware::PreventRequestForgery,
    routing::Router,
    session::StartSession,
    str::Ulid,
};

pub use data::{GrantRoles, Permission, PermissionCatalog, RoleGrantData, RoleKey, RolePolicy};
pub use http::authorized::Authorized;
pub use permit::{ActingUser, Permit, Policy, UserPermissions};
pub use service::RolesService;

/// Registers the roles service, its grant endpoint, and the role assignments table.
#[derive(Debug)]
pub struct RolesServiceProvider {
    /// Registers the role grant route with the application's account model.
    routes: fn(&mut Router),
}

impl RolesServiceProvider {
    /// Uses the application's authenticated account model for role checks.
    ///
    /// The host supplies a `users` table with a ULID key and a lockable `role_grant_recipients` view
    /// exposing the IDs of accounts eligible for direct grants.
    #[must_use]
    pub fn for_user<U: Authenticatable<Id = Ulid>>() -> Self {
        Self {
            routes: |route| {
                route
                    .post("/users/{user}/roles", http::handlers::store::<U>)
                    .middleware(EncryptCookies::default())
                    .middleware(StartSession)
                    .middleware(PreventRequestForgery::new());
            },
        }
    }
}

impl ServiceProvider for RolesServiceProvider {
    fn config(&self, config: &mut Config, _: &Env) {
        GrantRoles::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(RolesService::default());
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(self.routes);
    }
}
