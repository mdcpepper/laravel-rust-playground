//! Delivery and retry of user invitations issued through the HTTP endpoint.

use laravel::{
    config::mail::Resend, db, foundation::ApplicationBuilder, http::client, testing::prelude::*, time::Timestamp,
};

use users::invitations::deliver_pending;
#[path = "support/inviters.rs"]
mod invite_fixtures;
#[path = "support/postgres.rs"]
mod postgres;
use invite_fixtures::inviter;

/// Configures the actual mail transport for the test's in-process HTTP provider.
fn with_resend(builder: ApplicationBuilder) -> ApplicationBuilder {
    // The issuer and restarted workers must be able to decrypt the same invitation.
    builder
        .with_env("APP_KEY", "0123456789abcdef0123456789abcdef")
        .with_config(|config, _| {
            config.mail.add_mailer("resend", Resend::new("test-key"));
            config.mail.default = "resend".into();
        })
}

/// Runs the invitation HTTP request with the test database and mail provider.
fn mail_app() -> Application {
    with_resend(app::testing::configure()).create()
}

/// Starts a delivery worker that reads the committed invitation work.
fn mail_worker(database_url: &str) -> Application {
    with_resend(
        app::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_env("DATABASE_URL", database_url),
    )
    .create()
}

/// A restarted worker retries the same code privately after an earlier provider failure.
#[laravel::test(app = mail_app)]
async fn a_mail_failure_retries_the_same_code_after_restart(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let http = client::fake();
    let inviter = inviter().await?;
    let email = "recipient@example.test";

    let created = app
        .post("/api/invitations")
        .acting_as(&inviter)
        .json(json!({"name": "Recipient", "email": email}))
        .await;

    created.assert_status(201);
    http.assert_sent_count(0);

    drop(http);

    let id = created.json()["id"].as_str().unwrap().to_owned();
    let now = laravel::now();
    let expires = now.clone().plus(48.hours()).timestamp();

    let stored_expiry = db::table("invitations")
        .filter(db::col("user_id").eq(&id) & db::col("email").eq(email))
        .value::<Timestamp>("expires_at")
        .await?;

    assert_eq!(stored_expiry, Some(expires));

    let url = postgres::commit_fixtures().await?;

    let worker = mail_worker(&url);
    worker.travel_to(now.timestamp());

    let failed: serde_json::Value = worker
        .scope(async || {
            let http = client::fake().with("api.resend.com/emails", 503);
            assert!(deliver_pending().await.is_err());
            http.assert_sent_count(1);
            Ok::<_, laravel::Error>(http.sent().first().unwrap().json()?)
        })
        .await?;

    drop(worker);

    let worker = mail_worker(&url);

    worker.travel_to(now.timestamp());

    worker
        .scope(async || {
            let http = client::fake().with("api.resend.com/emails", json!({ "id": "sent" }));

            deliver_pending().await?;

            http.assert_sent_count(0);

            worker.travel(5.minutes());

            deliver_pending().await?;
            deliver_pending().await?;

            http.assert_sent_count(1);

            let sent: serde_json::Value = http.sent().first().unwrap().json()?;

            assert_eq!(failed["text"], sent["text"]);
            assert_eq!(sent["to"], json!([email]));
            assert!(sent.get("cc").is_none() && sent.get("bcc").is_none());

            let code = sent["text"].as_str().unwrap().lines().last().unwrap();
            assert!(!code.is_empty());

            let acknowledged = db::default_connection()?
                .query(include_str!("queries/invitation_code_matches.sql"))
                .bind(code)
                .bind(id)
                .scalar::<bool>()
                .await?;

            assert_eq!(acknowledged, Some(true));

            Ok(())
        })
        .await
}

/// Logging mail transports must leave secret invitations available for real delivery.
#[laravel::test]
async fn log_mailer_keeps_the_invitation_queued(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();

    let inviter = inviter().await?;

    app.post("/api/invitations")
        .acting_as(&inviter)
        .json(json!({"name":"Invitee", "email":"new@example.test"}))
        .await
        .assert_status(201);

    assert!(deliver_pending().await.is_err());

    mail.assert_nothing_sent();

    assert_eq!(
        db::table("invitations")
            .filter(db::col("encrypted_code").is_not_null())
            .count()
            .await?,
        1
    );

    Ok(())
}
