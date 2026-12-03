//! Application configuration shared by the resource tests.

use laravel::{Application, model::Users};
use roles::RolesServiceProvider;

use crate::{User, UsersServiceProvider};

#[path = "../tests/support/actor.rs"]
mod actor;
pub(crate) use actor::acting_user;

/// Builds the users application with session authentication for request tests.
pub(crate) fn users_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(UsersServiceProvider);
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(|auth, _| {
            auth.session::<Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(actor::routes);
        })
        .refresh_database()
        .create()
}

/// Grants permission to list users through the staff role.
pub(crate) async fn assign_reader(user: &User) -> laravel::Result<()> {
    laravel::db::table("user_roles")
        .insert(laravel::db::values! { user_id: user.id, role: "staff" })
        .await?;

    Ok(())
}
