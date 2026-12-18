//! Account password storage and session authentication through the application guard.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;

use accounts::Account;
use laravel::{
    auth::{Authenticatable, Authenticated},
    hash::PasswordHash,
    model::{create, model, update},
    prelude::*,
    str::Ulid,
    testing::prelude::*,
    time::Timestamp,
};

use users::{
    AccountPassword, User,
    http::handlers::{Users, sessions},
};

/// Exercises password writes and sign-in without exposing test endpoints in the application.
fn password_app() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/account", store);
                route.get("/test/me", async |Authenticated(user): Authenticated<User>| {
                    user.auth_id().to_string()
                });
            });
        })
        .create()
}

/// Test-only write target for the production password field conversion.
#[model(table = "users")]
struct PasswordRecord {
    /// Account receiving the credential.
    id: Ulid,
    /// Name supplied by the test handler.
    name: String,
    /// Login address supplied by the test handler.
    email: String,
    /// Hash written by the validated password.
    #[serde(skip)]
    password: PasswordHash,
    /// Creation timestamp set by Laravel.
    created_at: Timestamp,
    /// Last credential change.
    updated_at: Timestamp,
}

/// Only the submitted password is needed for these single-account tests.
#[laravel::input(fills = PasswordRecord)]
#[validate(anyone)]
struct Credentials {
    /// The exact password supplied by the client.
    password: AccountPassword,
}

/// Exercises the conversion from a validated request field to a stored password hash.
///
/// # Errors
///
/// Returns a validation, hashing or storage error.
async fn store(Valid(input): Valid<Credentials>) -> laravel::Result<()> {
    create!(PasswordRecord {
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

    let account = Account::by_email("reader@example.test").await?;
    login.assert_no_content();
    account.assert_authenticated(&login);

    let restored = app.get("/test/me").with_cookies_from(&login).await;
    assert_eq!(restored.assert_ok().text(), account.id.to_string());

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

    let account = Account::by_email("reader@example.test").await?;
    let login = app
        .post(route!(sessions::store)?)
        .json(json!({ "email": account.email, "password": password }))
        .await;
    login.assert_no_content();
    account.assert_authenticated(&login);

    Ok(())
}

/// A changed password invalidates the old session and signs the same account back in.
#[laravel::test(app = password_app)]
async fn setting_an_accounts_password_makes_it_usable_for_sign_in(app: Application) -> laravel::Result<()> {
    let account = Account::verified().email("reader@example.test").create().await?;
    let previous = account.sign_in(&app).await?;
    app.get(route!(Users::index)?)
        .with_cookies_from(&previous)
        .await
        .assert_forbidden();

    let mut user = PasswordRecord::find_or_fail(account.id).await?;
    let password = "🦀".repeat(64);

    update!(user {
        password: AccountPassword::from(password.as_str())
    })
    .await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&previous)
        .await
        .assert_unauthorized();

    let login = app
        .post(route!(sessions::store)?)
        .json(json!({ "email": "reader@example.test", "password": password }))
        .await;
    login.assert_no_content();
    account.assert_authenticated(&login);

    Ok(())
}
