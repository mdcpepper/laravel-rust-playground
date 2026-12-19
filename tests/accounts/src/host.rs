//! PostgreSQL host shared by the package's unit and integration tests.

use laravel::{
    Application,
    auth::Authenticatable,
    foundation::{ApplicationBuilder, ServiceProvider},
    str::Ulid,
};

use roles::RolesServiceProvider;
use tenancy::TenancyServiceProvider;

/// Installs users, tenancy and roles for the same identity.
pub fn configure<U: Authenticatable<Id = Ulid>>(base_path: &str, provider: impl ServiceProvider) -> ApplicationBuilder {
    test_postgres::configure(Application::configure().for_testing(base_path)).with_providers(|providers| {
        providers.add(provider);
        providers.add(TenancyServiceProvider::for_user::<U>());
        providers.add(RolesServiceProvider::for_user::<U>());
    })
}
