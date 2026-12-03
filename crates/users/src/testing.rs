//! Application configuration shared by the resource tests.

use laravel::{Application, db, model::Users};
use roles::RolesServiceProvider;

use crate::{ListUsers, User, UsersServiceProvider};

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
        .seed_once(reader_role)
        .create()
}

/// Supplies the listing role used by this test host.
#[db::seeder]
async fn reader_role() -> laravel::Result<()> {
    db::table("roles").insert(db::values! { key: "reader" }).await?;

    db::table("role_permissions")
        .insert(db::values! { role: "reader", permission: ListUsers::PERMISSION.key() })
        .await?;

    Ok(())
}

/// Assigns the test host's listing role to an account.
pub(crate) async fn assign_reader(user: &User) -> laravel::Result<()> {
    db::table("user_roles")
        .insert(db::values! { user_id: user.id, role: "reader" })
        .await?;

    Ok(())
}
