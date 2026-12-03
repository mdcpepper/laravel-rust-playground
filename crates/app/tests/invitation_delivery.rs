//! Delivery and retry of staff invitations issued through the HTTP endpoint.

use laravel::{config::mail::Resend, db, http::client, testing::prelude::*};

use users::invitations::deliver_pending;
#[path = "support/staff.rs"]
mod staff;
use staff::manager;

/// Uses the actual mail transport against an in-process fake HTTP provider.
fn mail_app() -> Application {
    app::testing::configure()
        .with_config(|config, _| {
            config.mail.add_mailer("resend", Resend::new("test-key"));
            config.mail.default = "resend".into();
        })
        .create()
}

/// A provider outage preserves the same invitation and a later attempt delivers its code.
#[laravel::test(app = mail_app)]
async fn a_mail_failure_retries_the_same_code_only_to_its_recipient(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let http = client::fake().with(
        "api.resend.com/emails",
        client::sequence().push(503).push(json!({"id": "sent"})),
    );

    let manager = manager().await?;

    let email = "recipient@example.test";

    let created = app
        .post("/api/staff")
        .acting_as(&manager)
        .json(json!({"name": "Recipient", "email": email}))
        .await;

    created.assert_status(201);

    let id = created.json()["id"].as_str().unwrap().to_owned();

    let expires = laravel::now().plus(48.hours()).timestamp();

    let stored_expiry = db::table("staff_invitations")
        .filter(db::col("user_id").eq(&id) & db::col("email").eq(email))
        .value::<laravel::time::Timestamp>("expires_at")
        .await?;

    assert_eq!(stored_expiry, Some(expires));

    http.assert_sent_count(0);

    assert!(deliver_pending().await.is_err());

    http.assert_sent_count(1);

    app.travel(5.minutes());

    deliver_pending().await?;
    deliver_pending().await?;

    http.assert_sent_count(2);

    let attempts: Vec<serde_json::Value> = http.sent().iter().map(|request| request.json().unwrap()).collect();

    assert_eq!(attempts[0]["text"], attempts[1]["text"]);
    assert_eq!(attempts[1]["to"], json!([email]));
    assert!(attempts[1].get("cc").is_none() && attempts[1].get("bcc").is_none());

    let code = attempts[1]["text"].as_str().unwrap().lines().last().unwrap();

    assert!(!code.is_empty());

    let matches = db::default_connection()?
        .query(include_str!("queries/staff_invitation_code_matches.sql"))
        .bind(code)
        .bind(id)
        .scalar::<bool>()
        .await?;

    assert_eq!(matches, Some(true));

    Ok(())
}

/// Logging mail transports must leave secret invitations available for real delivery.
#[laravel::test]
async fn log_mailer_keeps_the_invitation_queued(app: Application) -> laravel::Result<()> {
    let mail = laravel::mail::fake();

    let manager = manager().await?;

    app.post("/api/staff")
        .acting_as(&manager)
        .json(json!({"name":"Staff", "email":"new@example.test"}))
        .await
        .assert_status(201);

    assert!(deliver_pending().await.is_err());

    mail.assert_nothing_sent();

    assert_eq!(
        db::table("staff_invitations")
            .filter(db::col("encrypted_code").is_not_null())
            .count()
            .await?,
        1
    );

    Ok(())
}
