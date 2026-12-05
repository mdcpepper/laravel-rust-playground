//! Registers the roles service and grant route for the host's account model.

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

use crate::{GrantRoles, RolesService, http::handlers::RoleGrants, repository::RolesRepository, service::Service};

/// Registers role assignments and the PostgreSQL grant endpoint for the host's account model.
pub type RolesServiceProvider<U = ()> = Provider<RolesService, U>;

/// Pairs the authenticated account model with the service injected into the grant handler.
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
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(Service::<R>::default());
        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.routing().api(|route| {
            route
                .post("/users/{user}/roles", RoleGrants::<U, Service<R>>::store)
                .middleware(EncryptCookies::default())
                .middleware(StartSession)
                .middleware(PreventRequestForgery::new());
        });
    }
}
