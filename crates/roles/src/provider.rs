//! Registers roles, permissions and their routes for the host's guard identity.

use std::marker::PhantomData;

use laravel::{
    auth::Authenticatable,
    config::{Config, Env},
    container::Registrar,
    foundation::ServiceProvider,
    str::Ulid,
};

use crate::{
    GrantRoles, ManageRoles,
    actions::{
        BootstrapRoleAction, CreateRoleAction, EditRoleAction, GrantRoleAction, ListGrantableRolesAction,
        ListRolesAction, RevokeRoleAction,
    },
    api_credentials,
    http::handlers::{GrantableRoles, Permissions, RoleAssignments, RoleGrants, Roles},
    permit::{ResolvePermissionsAction, register_request_scope},
    repository::{DatabaseRoleCatalog, DatabaseRolesRepository, RoleCatalogRepository, RolesRepository},
};

laravel::db::migrations!(fn migrations = "database/migrations");

laravel::db::migrations!(fn tenant_migrations = "database/tenant_migrations");

/// Installs scoped roles only in hosts that supply tenants and the eligibility view.
pub fn register_tenant_roles(app: &mut Registrar) {
    app.migrations().add(tenant_migrations());
}

/// Installs PostgreSQL role management and assignment routes for the host's guard identity.
///
/// Register `RolesServiceProvider::for_user::<User>()` with the [identity type](trait@Authenticatable)
/// used by the host's session guard and [bearer provider](crate::BearerProvider).
/// The provider starts each request without authority and protects its own
/// routes with [`api_credentials`](crate::api_credentials()). Other packages
/// must attach that middleware to their own permit-protected routes.
pub type RolesServiceProvider<U = ()> = Provider<DatabaseRolesRepository, DatabaseRoleCatalog, U>;

/// Pairs the guard identity with the repositories used for role management and catalog reads.
#[derive(Debug)]
pub struct Provider<R, C, U = ()>(PhantomData<(R, C, U)>);

impl<R, C> Provider<R, C> {
    /// Uses the application's guard identity for role checks.
    ///
    /// The host supplies a `users` table with a ULID key and a lockable `role_grant_recipients` view
    /// exposing the IDs of accounts eligible for direct grants.
    #[must_use]
    pub fn for_user<U: Authenticatable<Id = Ulid>>() -> Provider<R, C, U> {
        Provider(PhantomData)
    }
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository + Default, C: RoleCatalogRepository + Default> ServiceProvider
    for Provider<R, C, U>
{
    fn config(&self, config: &mut Config, _: &Env) {
        GrantRoles::PERMISSION.register(config);
        ManageRoles::PERMISSION.register(config);
    }

    fn register(&self, app: &mut Registrar) {
        register_request_scope::<U>(app);

        app.instance(ListRolesAction::<C>::default());
        app.instance(CreateRoleAction::<R>::default());
        app.instance(EditRoleAction::<R>::default());
        app.instance(ListGrantableRolesAction::<C>::default());
        app.instance(GrantRoleAction::<R>::default());
        app.instance(RevokeRoleAction::<R>::default());
        app.instance(ResolvePermissionsAction::<R>::default());
        app.instance(BootstrapRoleAction::<R>::default());

        app.migrations().add(migrations());

        app.routing().api(|route| {
            route.middleware(api_credentials::<U>()).group(|route| {
                route.get("/permissions", Permissions::index::<U, R>);
                route.get("/roles", Roles::<U, R>::index::<C>);
                route.get("/roles/grantable", GrantableRoles::index::<U, R, C>);
                route.post("/roles", Roles::<U, R>::store);
                route.patch("/roles/{role}", Roles::<U, R>::update);
                route.patch("/roles/grantable", Roles::<U, R>::update_grantable);
                route.post("/users/{user}/roles", RoleGrants::store::<U, R>);
                route.delete("/users/{user}/roles/{role}", RoleAssignments::destroy::<U, R>);
            });
        });
    }
}
