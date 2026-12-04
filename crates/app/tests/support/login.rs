//! Session authentication for account creation feature tests.

use laravel::{auth::Auth, foundation::ApplicationBuilder, prelude::*};

use users::{AccountPassword, User};

/// Adds a test-only sign-in route using the application's database session guard.
pub(super) fn app_with_login() -> Application {
    with_login(app::testing::configure()).create()
}

/// Configures the session guard and sign-in route for account lifecycle tests.
pub(super) fn with_login(builder: ApplicationBuilder) -> ApplicationBuilder {
    builder
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>, Valid(input): Valid<Login>| {
                    User::sign_in(&auth, &input.email, input.password).await
                });
            });
        })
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
