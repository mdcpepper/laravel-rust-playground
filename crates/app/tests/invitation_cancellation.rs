//! Withdrawal of pending invitations by the original inviter.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;

use accounts::Account;
use laravel::{
    db,
    testing::{TestResponse, prelude::*},
};

use roles::ManageRoles;
use users::InviteUsers;

#[path = "support/inviters.rs"]
mod invite_fixtures;
#[path = "support/locks.rs"]
mod locks;
#[path = "support/postgres.rs"]
mod postgres;

/// Issues a roleless invitation through the public endpoint.
async fn invite(app: &Application, login: &TestResponse, email: &str) -> TestResponse {
    app.post("/api/invitations")
        .with_cookies_from(login)
        .json(json!({"name": "Recipient", "email": email}))
        .await
}

/// Permission is checked before the route ID, and the session must belong to the original inviter.
#[laravel::test]
async fn only_the_original_inviter_with_current_authority_can_cancel(app: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;
    let login = inviter.sign_in(&app).await?;
    let created = invite(&app, &login, "recipient@example.test").await;

    created.assert_status(201);

    let id = created.json()["id"].as_str().unwrap().to_owned();
    let path = format!("/api/invitations/{id}");

    app.delete(&path).await.assert_unauthorized();

    app.delete(&path)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    let other = Account::verified().create().await?;

    invite_fixtures::assign_role(
        &other,
        "coordinators",
        &[ManageRoles::PERMISSION, InviteUsers::PERMISSION],
    )
    .await?;

    let other_login = other.sign_in(&app).await?;
    app.delete(&path)
        .with_cookies_from(&other_login)
        .await
        .assert_forbidden();

    db::table("user_roles")
        .filter(db::col("user_id").eq(inviter.id))
        .delete()
        .await?;

    invite_fixtures::assign_role(&inviter, "policy-editors", &[ManageRoles::PERMISSION]).await?;

    for target in [&path[..], "/api/invitations/invalid"] {
        app.delete(target).with_cookies_from(&login).await.assert_forbidden();
    }

    app.assert_database_has("invitations", json!({"user_id": id, "inviter_id": inviter.id}))
        .await;

    invite(&app, &other_login, "recipient@example.test")
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    Ok(())
}

/// The request sees the grant during authorization and waits for its concurrent removal before releasing anything.
#[laravel::test]
async fn revocation_while_cancellation_waits_preserves_the_invitation(fixture: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;
    let fixture_login = inviter.sign_in(&fixture).await?;
    let created = invite(&fixture, &fixture_login, "invitee@example.test").await;

    created.assert_status(201);

    let id = created.json()["id"].as_str().unwrap().to_owned();

    let app = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", postgres::commit_fixtures().await?)
        .create();

    app.boot().await?;

    app.scope(async || {
        let pool = sqlx::PgPool::connect(&crate::postgres::database_url().await?).await?;

        let login = inviter.sign_in(&app).await?;
        let mut revocation = pool.begin().await?;

        sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
            .bind(inviter.id.to_string())
            .execute(&mut *revocation)
            .await?;

        let (cancelled, revoked) = tokio::join!(
            async {
                app.delete(format!("/api/invitations/{id}"))
                    .with_cookies_from(&login)
                    .await
            },
            async {
                locks::wait_for_blocked_sessions(&pool, 1).await?;
                Ok::<_, laravel::Error>(revocation.commit().await?)
            }
        );

        revoked?;

        cancelled.assert_forbidden();

        app.assert_database_has("invitations", json!({"user_id": id, "inviter_id": inviter.id}))
            .await;

        app.assert_database_has("users", json!({"id": id, "invitation_accepted_at": null}))
            .await;

        Ok(())
    })
    .await
}

/// Expiry closes the cancellation window even when the expired account still reserves the address.
#[laravel::test]
async fn cancellation_at_the_deadline_returns_not_found(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let inviter = invite_fixtures::inviter().await?;
    let login = inviter.sign_in(&app).await?;
    let created = invite(&app, &login, "recipient@example.test").await;

    created.assert_status(201);

    let id = created.json()["id"].as_str().unwrap().to_owned();

    app.travel(48.hours());
    let login = inviter.sign_in(&app).await?;

    app.delete(format!("/api/invitations/{id}"))
        .with_cookies_from(&login)
        .await
        .assert_not_found();

    app.assert_database_has("invitations", json!({"user_id": id})).await;

    Ok(())
}

/// A failed cascade leaves the reservation and delivery retryable. A later withdrawal permits registration.
#[laravel::test]
async fn failed_release_preserves_the_invitation_until_retry(app: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    let email = "invitee@example.test";

    let created = invite(&app, &login, email).await;

    created.assert_status(201);

    let id = created.json()["id"].as_str().unwrap().to_owned();

    let path = format!("/api/invitations/{id}");

    let queued = db::table("invitations")
        .value::<String>("encrypted_code")
        .await?
        .unwrap();

    db::query!(
        "CREATE FUNCTION reject_withdrawal() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'simulated release failure'; END $$;
         CREATE TRIGGER reject_withdrawal AFTER DELETE ON invitations
            FOR EACH ROW EXECUTE FUNCTION reject_withdrawal()"
    )
    .unprepared()
    .await?;

    app.delete(&path)
        .with_cookies_from(&login)
        .await
        .assert_internal_server_error();

    app.assert_database_has("users", json!({"id": id, "invitation_accepted_at": null}))
        .await;

    app.assert_database_has("invitations", json!({"user_id": id, "encrypted_code": queued}))
        .await;

    invite(&app, &login, email)
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    db::query!("DROP TRIGGER reject_withdrawal ON invitations")
        .unprepared()
        .await?;

    app.delete(&path).with_cookies_from(&login).await.assert_no_content();

    let registered = app
        .post("/api/register")
        .json(json!({"name":"Registrant", "email":email.to_uppercase(), "password":accounts::PASSWORD}))
        .await;

    registered.assert_status(201).assert_json_path("roles", json!([]));

    let new_id = registered.json()["id"].clone();

    assert_ne!(new_id, id);

    app.delete(&path).with_cookies_from(&login).await.assert_not_found();
    app.assert_database_has("users", json!({"id": new_id})).await;

    Ok(())
}

/// A withdrawal releases the address immediately. A retry keeps the replacement intact.
#[laravel::test]
async fn cancellation_releases_only_the_original_reservation(app: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    let created = invite(&app, &login, "Straße@example.test").await;
    created.assert_status(201);

    let id = created.json()["id"].as_str().unwrap().to_owned();

    let path = format!("/api/invitations/{id}");

    db::table("user_roles")
        .insert(db::values! { user_id: &id, role: "recruiters" })
        .await?;

    app.delete(&path).with_cookies_from(&login).await.assert_no_content();

    app.assert_database_missing("users", json!({"id": id})).await;
    app.assert_database_empty("invitations").await;
    app.assert_database_missing("user_roles", json!({"user_id": id})).await;

    let replacement = invite(&app, &login, " STRASSE@example.test ").await;

    replacement
        .assert_status(201)
        .assert_json_path("requested_roles", json!([]));

    let new_id = replacement.json()["id"].clone();

    assert_ne!(new_id, id);

    app.delete(&path).with_cookies_from(&login).await.assert_not_found();

    app.assert_database_has("invitations", json!({"user_id": new_id})).await;

    app.assert_database_missing("user_roles", json!({"user_id": new_id}))
        .await;

    invite(&app, &login, "Straße@example.test")
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    Ok(())
}
