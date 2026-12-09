//! Guest sign-in through the production JSON API.

use laravel::{prelude::route, testing::prelude::*};
use users::{
    ListUsers, User, UserFactory,
    http::handlers::{Users, sessions},
};

#[path = "support/roles.rs"]
mod role_fixtures;

/// The login lookup uses the uniqueness index's Unicode comparison, including for legacy rows.
#[laravel::test]
async fn an_equivalent_email_starts_a_session_with_the_accounts_permissions(app: Application) -> laravel::Result<()> {
    let stored = "\u{a0}Straße@Example.test\t";

    let reader = User::factory().unverified().create().email(stored).await?;
    role_fixtures::assign_role(&reader, "readers", &[ListUsers::PERMISSION]).await?;

    let session = app
        .post("/api/sessions")
        .json(json!({ "email": " STRASSE@example.TEST\u{2003}", "password": UserFactory::PASSWORD }))
        .await;

    session.assert_no_content().assert_authenticated_as(&reader);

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
    let user = User::factory().create().await?;

    let denied = app
        .post(route!(sessions::store)?)
        .header("sec-fetch-site", "cross-site")
        .json(json!({ "email": user.email, "password": UserFactory::PASSWORD }))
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
    let user = User::factory().create().await?;
    let credentials = json!({ "email": user.email, "password": UserFactory::PASSWORD });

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

    app.post(&url)
        .with_ip([192, 0, 2, 2])
        .json(&credentials)
        .await
        .assert_no_content();

    app.travel(1.minutes());
    app.post(url).json(credentials).await.assert_no_content();

    Ok(())
}

/// An extra field cannot enable persistent login, and a signed-in caller cannot switch identities.
#[laravel::test]
async fn only_guests_with_the_expected_fields_can_start_a_session(app: Application) -> laravel::Result<()> {
    let first = User::factory().create().await?;
    let second = User::factory().create().await?;

    let url = route!(sessions::store)?;

    app.post(&url)
        .json(json!({ "email": first.email, "password": UserFactory::PASSWORD, "remember": true }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["remember"])
        .assert_guest();

    let session = app
        .post(&url)
        .json(json!({ "email": first.email, "password": UserFactory::PASSWORD }))
        .await;

    session.assert_no_content();

    let denied = app
        .post(url)
        .with_cookies_from(&session)
        .json(json!({ "email": second.email, "password": UserFactory::PASSWORD }))
        .await;

    denied.assert_forbidden();

    app.get(route!(Users::index)?)
        .with_cookies_from(&denied)
        .await
        .assert_authenticated_as(&first);

    Ok(())
}
