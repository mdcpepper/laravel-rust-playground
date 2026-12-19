//! PostgreSQL host shared by the users package's unit and integration tests.

mod actor;

use laravel::{
    Application,
    foundation::{ApplicationBuilder, ServiceProvider},
};
use roles::RolesServiceProvider;

use super::{User, configure_session_auth};
pub(super) use actor::exercise;

/// Installs the selected users provider and the roles provider for the same identity.
pub(super) fn configure(provider: impl ServiceProvider) -> ApplicationBuilder {
    test_postgres::configure(Application::configure().for_testing(env!("CARGO_MANIFEST_DIR"))).with_providers(
        |providers| {
            providers.add(provider);
            providers.add(RolesServiceProvider::for_user::<User>());
        },
    )
}

/// Registers session authentication and the test route for exercising actions.
pub(super) fn authenticated(provider: impl ServiceProvider) -> ApplicationBuilder {
    configure(provider)
        .with_auth(configure_session_auth)
        .with_routing(|routing, _| {
            routing.api(actor::routes);
        })
}
