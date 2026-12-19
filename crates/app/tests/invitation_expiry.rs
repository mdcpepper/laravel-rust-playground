//! Reclaiming an expired account reservation through the public API.

pub mod common;

use laravel::{
    db,
    testing::{TestResponse, prelude::*},
};

use test_accounts::{Account, PASSWORD};

/// Stored spelling of the reserved address.
const EMAIL: &str = "Straße@example.test";

/// A guest requests a new account using an equivalent address.
async fn register(app: &Application) -> TestResponse {
    app.post("/api/register")
        .json(json!({"name": "Registrant", "email": " STRASSE@EXAMPLE.TEST ", "password": PASSWORD}))
        .await
}

/// A signed-in inviter requests a fresh reservation.
async fn invite(app: &Application, login: &TestResponse, email: &str) -> TestResponse {
    app.post("/api/invitations")
        .with_cookies_from(login)
        .json(json!({"name": "Invitee", "email": email}))
        .await
}

/// Neither creation path can take a live address. At the deadline a guest can reclaim it.
#[laravel::test(app = common::create)]
async fn registration_reclaims_the_reservation_at_expiry(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let inviter = common::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    let pending = invite(&app, &login, EMAIL).await;

    pending.assert_status(201);

    let retired = pending.json()["id"].clone();

    db::table("user_roles")
        .insert(db::values! { user_id: retired.as_str().unwrap(), role: "recruiters" })
        .await?;

    let expires_at = laravel::now().plus(48.hours()).timestamp();

    app.travel_to(expires_at.checked_sub(1.seconds())?);

    register(&app).await.assert_unprocessable().assert_invalid(&["email"]);

    let login = inviter.sign_in(&app).await?;

    invite(&app, &login, "strasse@EXAMPLE.TEST")
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    app.travel(1.seconds());

    let created = register(&app).await;

    created.assert_status(201).assert_json_path("roles", json!([]));

    let replacement = created.json()["id"].clone();

    assert_ne!(retired, replacement);

    app.assert_database_missing("users", json!({"id": retired})).await;
    app.assert_database_empty("invitations").await;

    app.assert_database_missing("user_roles", json!({"user_id": retired}))
        .await;

    app.assert_database_missing("user_roles", json!({"user_id": replacement}))
        .await;

    Ok(())
}

/// Releasing the expired address and creating its replacement must commit together.
#[laravel::test(app = common::create)]
async fn a_skipped_registration_restores_the_expired_reservation(app: Application) -> laravel::Result<()> {
    let inviter = common::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    invite(&app, &login, EMAIL).await.assert_created();

    let pending = Account::by_email(EMAIL).await?;

    app.travel(49.hours());

    db::query!(
        "CREATE FUNCTION skip_registration() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
         CREATE TRIGGER skip_registration BEFORE INSERT ON users
            FOR EACH ROW EXECUTE FUNCTION skip_registration()"
    )
    .unprepared()
    .await?;

    register(&app).await.assert_internal_server_error();

    assert_eq!(Account::by_email(EMAIL).await?, pending);

    app.assert_database_has("invitations", json!({"user_id": pending.id, "email": EMAIL}))
        .await;

    db::query!("DROP TRIGGER skip_registration ON users")
        .statement()
        .await?;

    register(&app).await.assert_created();

    app.assert_database_empty("invitations").await;

    Ok(())
}

/// A stale invitation cannot release an account whose stored address or pending state has changed.
#[laravel::test(app = common::create)]
async fn expiry_requires_the_pending_account_and_its_original_address(app: Application) -> laravel::Result<()> {
    let inviter = common::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    invite(&app, &login, EMAIL).await.assert_status(201);

    let pending = Account::by_email(EMAIL).await?;

    app.travel(49.hours());

    db::table("users")
        .filter(db::col("id").eq(pending.id))
        .update(db::values! { email: EMAIL.to_lowercase() })
        .await?;

    register(&app).await.assert_unprocessable().assert_invalid(&["email"]);

    db::table("users")
        .filter(db::col("id").eq(pending.id))
        .update(db::values! { email: EMAIL, invitation_accepted_at: laravel::now().timestamp() })
        .await?;

    register(&app).await.assert_unprocessable().assert_invalid(&["email"]);

    app.assert_database_has("users", json!({"id": pending.id, "email": EMAIL}))
        .await;

    app.assert_database_has("invitations", json!({"user_id": pending.id, "email": EMAIL}))
        .await;

    Ok(())
}
