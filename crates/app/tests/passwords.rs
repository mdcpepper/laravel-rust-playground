//! Account password storage and session authentication through the application guard.

use laravel::{
    auth::Authenticated,
    model::{create, update},
    prelude::*,
    testing::prelude::*,
};

use users::{AccountPassword, User, http::handlers::sessions};

/// Exercises password writes and sign-in without exposing test endpoints in the application.
fn password_app() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/account", store);
                route.get("/test/me", async |Authenticated(user): Authenticated<User>| user.email);
            });
        })
        .create()
}

/// Only the submitted password is needed for these single-account tests.
#[laravel::input(fills = User)]
#[validate(anyone)]
struct Credentials {
    /// The exact password supplied by the client.
    password: AccountPassword,
}

/// Writes the credential through the same model field used by both creation flows.
async fn store(Valid(input): Valid<Credentials>) -> laravel::Result<()> {
    create!(User {
        name: "Reader",
        email: "reader@example.test",
        ..input
    })
    .await?;

    Ok(())
}

/// Every character, including surrounding spaces and the suffix beyond byte 72, matters.
#[laravel::test(app = password_app)]
async fn the_entire_unicode_password_authenticates_a_session(app: Application) -> laravel::Result<()> {
    let password = format!(" {} ", "界".repeat(126));

    app.post("/test/account")
        .json(json!({ "password": password }))
        .await
        .assert_ok();

    for wrong in [
        password.trim_start(),
        password.trim_end(),
        &format!("{}!", password.trim_end()),
    ] {
        app.post(route!(sessions::store)?)
            .json(json!({ "email": "reader@example.test", "password": wrong }))
            .await
            .assert_unprocessable()
            .assert_invalid(&["email"]);
    }

    let login = app
        .post(route!(sessions::store)?)
        .json(json!({ "email": "reader@example.test", "password": password }))
        .await;

    login.assert_no_content();

    app.get("/test/me")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see("reader@example.test");

    Ok(())
}

/// Character counts are inclusive and a password can consist entirely of spaces.
#[laravel::test(app = password_app)]
async fn account_creation_enforces_the_character_boundaries(app: Application) -> laravel::Result<()> {
    for password in ["界".repeat(14), "x".repeat(129)] {
        app.post("/test/account")
            .json(json!({ "password": password }))
            .await
            .assert_unprocessable()
            .assert_invalid(&["password"]);
    }

    let password = " ".repeat(15);

    app.post("/test/account")
        .json(json!({ "password": password }))
        .await
        .assert_ok();

    app.post(route!(sessions::store)?)
        .json(json!({ "email": "reader@example.test", "password": password }))
        .await
        .assert_no_content();

    Ok(())
}

/// Setting the password on an already-created account uses the same policy and hash format.
#[laravel::test(app = password_app)]
async fn setting_an_accounts_password_makes_it_usable_for_sign_in(app: Application) -> laravel::Result<()> {
    let mut user = User::factory().create().email("reader@example.test").await?;
    let password = "🦀".repeat(64);

    update!(user {
        password: AccountPassword::from(password.as_str())
    })
    .await?;

    app.post(route!(sessions::store)?)
        .json(json!({ "email": "reader@example.test", "password": password }))
        .await
        .assert_no_content();

    Ok(())
}
