//! Application configuration shared by the resource tests.

use laravel::{Application, model::Users};
use roles::RolesServiceProvider;

use crate::{User, UsersServiceProvider};

/// Builds the users application with session authentication for request tests.
pub(crate) fn users_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(UsersServiceProvider::default());
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(|auth, _| {
            auth.session::<Users<User>>();
        })
        .refresh_database()
        .create()
}
