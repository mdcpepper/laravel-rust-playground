//! Hosts the tenancy migrations and routes for the application's guard identity.

use std::marker::PhantomData;

use laravel::{auth::Authenticatable, container::Registrar, foundation::ServiceProvider, str::Ulid};

use crate::{
    actions::{DiscoverTenanciesAction, ProvisionTenantAction},
    http::handlers::list::Tenancies,
    repository::{DatabaseTenancyRepository, TenancyRepository},
};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Installs tenancy discovery for the same identity as the [roles provider](roles::RolesServiceProvider).
pub type TenancyServiceProvider<U = ()> = Provider<DatabaseTenancyRepository, U>;

/// Registers discovery with the repository selected by the host.
#[derive(Debug)]
pub struct Provider<R, U = ()>(PhantomData<(R, U)>);

impl<R> Provider<R> {
    /// Uses the host's session guard and bearer provider.
    #[must_use]
    pub fn for_user<U: Authenticatable<Id = Ulid>>() -> Provider<R, U> {
        Provider(PhantomData)
    }
}

impl<R: TenancyRepository + Default, U: Authenticatable<Id = Ulid>> ServiceProvider for Provider<R, U> {
    fn register(&self, app: &mut Registrar) {
        app.instance(DiscoverTenanciesAction::<R>::default());
        app.instance(ProvisionTenantAction::<R>::default());
        app.migrations().add(migrations());
        roles::register_tenant_roles(app);

        app.routing().api(|route| {
            route
                .get("/tenancies", Tenancies::<U, DiscoverTenanciesAction<R>>::index)
                .middleware(roles::api_credentials::<U>());
        });
    }
}
