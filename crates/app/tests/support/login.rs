//! Session authentication for account creation feature tests.

use laravel::{auth::Auth, prelude::*};
use users::{AccountPassword, User};

/// Adds a test-only sign-in route using the application's database session guard.
pub(super) fn app_with_login() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>, Valid(input): Valid<Login>| {
                    User::sign_in(&auth, &input.email, input.password).await
                });
            });
        })
        .create()
}

/// Credentials submitted to the test sign-in route.
#[laravel::input]
#[validate(anyone)]
struct Login {
    /// Account to look up.
    email: String,

    /// Password to check.
    password: AccountPassword,
}
