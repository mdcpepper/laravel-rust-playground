//! Registers roles, permissions and their routes for the host's account model.

use std::marker::PhantomData;

use laravel::{
    auth::Authenticatable,
    config::{Config, Env},
    container::Registrar,
    cookie::EncryptCookies,
    foundation::ServiceProvider,
    http::middleware::PreventRequestForgery,
    session::StartSession,
    str::Ulid,
};

use crate::{
    GrantRoles, ManageRoles, RolesService,
    http::handlers::{GrantableRoles, Permissions, RoleAssignments, RoleGrants, Roles},
    repository::RolesRepository,
    service::Service,
};

/// Installs PostgreSQL role management and assignment routes for the host's account model.
pub type RolesServiceProvider<U = ()> = Provider<RolesService, U>;

/// Pairs the authenticated account model with the service injected into the handlers.
#[derive(Debug)]
pub struct Provider<S, U = ()>(PhantomData<(S, U)>);

impl<S> Provider<S> {
    /// Uses the application's authenticated account model for role checks.
    ///
    /// The host supplies a `users` table with a ULID key and a lockable `role_grant_recipients` view
    /// exposing the IDs of accounts eligible for direct grants.
    #[must_use]
    pub fn for_user<U: Authenticatable<Id = Ulid>>() -> Provider<S, U> {
        Provider(PhantomData)
    }
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository + Default> ServiceProvider for Provider<Service<R>, U> {
    fn config(&self, config: &mut Config, _: &Env) {
        GrantRoles::PERMISSION.register(config);
        ManageRoles::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        app.middleware().append(crate::http::authorized::scope_authority);
        app.instance(Service::<R>::default());
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new())
                .group(|route| {
                    route.get("/permissions", Permissions::<U, Service<R>>::index);
                    route.get("/roles", Roles::<U, Service<R>>::index);
                    route.get("/roles/grantable", GrantableRoles::<U, Service<R>>::index);
                    route.post("/roles", Roles::<U, Service<R>>::store);
                    route.patch("/roles/{role}", Roles::<U, Service<R>>::update);
                    route.patch("/roles/grantable", Roles::<U, Service<R>>::update_grantable);
                    route.post("/users/{user}/roles", RoleGrants::<U, Service<R>>::store);
                    route.delete("/users/{user}/roles/{role}", RoleAssignments::<U, Service<R>>::destroy);
                });
        });
    }
}
