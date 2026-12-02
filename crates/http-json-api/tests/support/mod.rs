//! Accounts and cookie-based authentication shared by the resource feature tests.

use laravel::{
    auth::Auth,
    db::{self, values},
    hash::Password,
    testing::prelude::*,
};
use roles::Role;
use users::User;

/// Provisions initial role assignments in the isolated test database.
pub(super) async fn with_roles(user: &User, roles: &[Role]) -> laravel::Result<()> {
    let rows = roles
        .iter()
        .map(|role| values! { user_id: user.id, role: *role })
        .collect::<Vec<_>>();
    db::table("user_roles").insert(rows).await?;
    Ok(())
}

/// Adds a session login route for exercising API requests with real cookies.
pub(super) fn app_with_login() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    auth.attempt("reader@example.com", &Password::from("password")).await?;
                    Ok(())
                });
            });
        })
        .create()
}
