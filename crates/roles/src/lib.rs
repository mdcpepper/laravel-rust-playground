//! Role assignments and authorization based on the signed-in account's roles.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod authorization;
mod data;
pub mod http;
mod repository;
mod service;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use http::permit::AccountGuard;
use laravel::{
    auth::Authenticatable, container::Registrar, cookie::EncryptCookies, foundation::ServiceProvider,
    http::middleware::PreventRequestForgery, session::StartSession, str::Ulid,
};

pub use authorization::{All, CanListUsers, GrantRolePermit, IsManager, IsStaff, Permit, Requirement};
pub(crate) use data::Permission;
pub use data::{Role, RoleGrantData};
pub use service::RolesService;

/// Registers the roles service, its grant endpoint, and the role assignments table.
#[derive(Debug)]
pub struct RolesServiceProvider {
    /// Identifies the account whose roles the permit extractor should check.
    guard: AccountGuard,
}

impl RolesServiceProvider {
    /// Uses the application's authenticated account model for role checks.
    #[must_use]
    pub fn for_user<U: Authenticatable<Id = Ulid>>() -> Self {
        Self {
            guard: AccountGuard::for_user::<U>(),
        }
    }
}

impl ServiceProvider for RolesServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(self.guard);
        app.instance(RolesService::default());
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .post("/users/{user}/roles", http::handlers::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());
        });
    }
}
