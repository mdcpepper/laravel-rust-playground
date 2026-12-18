//! Guest sign-in through the production JSON API.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;

use accounts::Account;
use laravel::{prelude::route, testing::prelude::*};
use users::{
    ListUsers,
    http::handlers::{Users, sessions},
};

#[path = "support/roles.rs"]
mod role_fixtures;

/// The login lookup uses the uniqueness index's Unicode comparison, including for legacy rows.
#[laravel::test]
async fn an_equivalent_email_starts_a_session_with_the_accounts_permissions(app: Application) -> laravel::Result<()> {
    let stored = "\u{a0}Straße@Example.test\t";

    let reader = Account::unverified().email(stored).create().await?;
    role_fixtures::assign_role(&reader, "readers", &[ListUsers::PERMISSION]).await?;

    let session = app
        .post(route!(sessions::store)?)
        .json(json!({ "email": " STRASSE@example.TEST\u{2003}", "password": accounts::PASSWORD }))
        .await;

    session.assert_no_content();
    reader.assert_authenticated(&session);

    app.get(route!(Users::index)?)
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_json_fragment(json!({ "id": reader.id, "name": reader.name, "email": stored }));

    Ok(())
}

/// A cross-site request with valid credentials and no CSRF token leaves the caller a guest.
#[laravel::test]
async fn session_creation_requires_request_forgery_protection(app: Application) -> laravel::Result<()> {
    let user = Account::verified().create().await?;

    let denied = app
        .post(route!(sessions::store)?)
        .header("sec-fetch-site", "cross-site")
        .json(json!({ "email": user.email, "password": accounts::PASSWORD }))
        .await;

    denied
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch")
        .assert_guest();

    app.get(route!(Users::index)?)
        .with_cookies_from(&denied)
        .await
        .assert_unauthorized();

    Ok(())
}

/// Guest sign-in attempts share a per-IP allowance even when the body is invalid.
#[laravel::test]
async fn guest_sign_in_is_limited_to_ten_attempts_per_ip_per_minute(app: Application) -> laravel::Result<()> {
    let user = Account::verified().create().await?;
    let credentials = json!({ "email": user.email, "password": accounts::PASSWORD });

    let url = route!(sessions::store)?;

    app.freeze_time();

    for _ in 0..10 {
        app.post(&url).json(json!({})).await.assert_unprocessable();
    }

    app.post(&url)
        .json(&credentials)
        .await
        .assert_status(429)
        .assert_header("retry-after", "60")
        .assert_guest();

    let other_ip = app.post(&url).with_ip([192, 0, 2, 2]).json(&credentials).await;
    other_ip.assert_no_content();
    user.assert_authenticated(&other_ip);

    app.travel(1.minutes());
    let retry = app.post(url).json(credentials).await;
    retry.assert_no_content();
    user.assert_authenticated(&retry);

    Ok(())
}

/// An extra field cannot enable persistent login, and a signed-in caller cannot switch identities.
#[laravel::test]
async fn only_guests_with_the_expected_fields_can_start_a_session(app: Application) -> laravel::Result<()> {
    let first = Account::verified().create().await?;
    let second = Account::verified().create().await?;

    let url = route!(sessions::store)?;

    app.post(&url)
        .json(json!({ "email": first.email, "password": accounts::PASSWORD, "remember": true }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["remember"])
        .assert_guest();

    let session = app
        .post(&url)
        .json(json!({ "email": first.email, "password": accounts::PASSWORD }))
        .await;

    session.assert_no_content();
    first.assert_authenticated(&session);

    let denied = app
        .post(url)
        .with_cookies_from(&session)
        .json(json!({ "email": second.email, "password": accounts::PASSWORD }))
        .await;

    denied.assert_forbidden();
    first.assert_authenticated(&denied);

    let listing = app.get(route!(Users::index)?).with_cookies_from(&denied).await;
    listing.assert_forbidden();
    first.assert_authenticated(&listing);

    Ok(())
}
