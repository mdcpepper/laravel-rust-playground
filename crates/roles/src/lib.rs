//! Role assignments and authorization based on the signed-in account's roles.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod data;
pub mod http;
mod permit;
mod repository;
mod requirements;
mod service;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use laravel::{
    auth::Authenticatable, container::Registrar, cookie::EncryptCookies, foundation::ServiceProvider,
    http::middleware::PreventRequestForgery, routing::Router, session::StartSession, str::Ulid,
};

pub use data::{
    CanListUsers, DifferentRecipient, GrantRolePermit, GrantRoles, IsManager, IsStaff, Role, RoleGrantData, RolePolicy,
};
pub use http::{authorized::Authorized, middleware::load_user_roles};
pub use permit::{AccountRoles, Permit, Policy, RequestUser};
pub use requirements::{All, Requirement};
pub use service::RolesService;

/// Registers the roles service, its grant endpoint, and the role assignments table.
#[derive(Debug)]
pub struct RolesServiceProvider {
    /// Registers the role grant route with the application's account model.
    routes: fn(&mut Router),
}

impl RolesServiceProvider {
    /// Uses the application's authenticated account model for role checks.
    #[must_use]
    pub fn for_user<U: Authenticatable<Id = Ulid>>() -> Self {
        Self {
            routes: |route| {
                route
                    .post("/users/{user}/roles", http::handlers::store::<U>)
                    .middleware(EncryptCookies::default())
                    .middleware(StartSession)
                    .middleware(PreventRequestForgery::new())
                    .middleware(load_user_roles::<U>());
            },
        }
    }
}

impl ServiceProvider for RolesServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(RolesService::default());
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(self.routes);
    }
}
