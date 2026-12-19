//! Resending a private code for an existing reservation.

use laravel::{db, mail, testing::prelude::*};

use test_accounts::{Account, PASSWORD};
use users::invitations::deliver_pending;

use crate::common;

use super::{EMAIL, accept, invitation_app, invite_as, role_invitations};

/// Only the replacement code delivered by the scheduler can activate the same account.
#[laravel::test(app = invitation_app)]
async fn resend_rotates_the_code_and_preserves_the_inviters_session(app: Application) -> laravel::Result<()> {
    let inviter = common::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    let old = invite_as(&app, &login).await?;

    let pending = Account::by_email(EMAIL).await?;

    let path = format!("/api/invitations/{}/resend", pending.id);

    let mailbox = mail::fake();

    let response = app.post(&path).with_cookies_from(&login).await;
    response.assert_status(202);

    inviter.assert_authenticated(&response);

    assert!(response.text().is_empty());

    mailbox.assert_nothing_sent();

    accept(&app, &old, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    deliver_pending().await?;

    let messages = mailbox.sent::<mail::Message>();
    assert_eq!(messages.len(), 1);

    let message = messages.first().unwrap();
    assert!(message.has_to(EMAIL));

    let new = message.text().unwrap().lines().last().unwrap();

    accept(&app, new, PASSWORD).await.assert_no_content();

    app.assert_database_has("users", json!({"id":pending.id,"email":EMAIL}))
        .await;

    app.post(path).with_cookies_from(&login).await.assert_not_found();

    Ok(())
}

/// A last-second resend states the exact original deadline and cannot reserve the address past it.
#[laravel::test(app = invitation_app)]
async fn resend_one_second_before_expiry_keeps_the_deadline(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let expires = laravel::now().plus(48.hours()).timestamp();

    let inviter = common::inviter().await?;
    let login = inviter.sign_in(&app).await?;

    invite_as(&app, &login).await?;

    let pending = Account::by_email(EMAIL).await?;

    let path = format!("/api/invitations/{}/resend", pending.id);

    app.travel_to(expires.checked_sub(1.seconds())?);

    let login = inviter.sign_in(&app).await?;

    app.post(&path).with_cookies_from(&login).await.assert_status(202);

    let mailbox = mail::fake();

    deliver_pending().await?;

    let messages = mailbox.sent::<mail::Message>();

    let text = messages.first().unwrap().text().unwrap();

    assert!(
        text.contains(&expires.to_string()),
        "the email must give the original deadline"
    );

    let code = text.lines().last().unwrap();

    app.travel_to(expires);

    accept(&app, code, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    app.post(&path).with_cookies_from(&login).await.assert_not_found();

    app.post("/api/register")
        .json(json!({"name":"New registrant","email":EMAIL,"password":PASSWORD}))
        .await
        .assert_status(201);

    app.assert_database_missing("users", json!({ "id": pending.id })).await;

    Ok(())
}

/// Request fields can neither change the reservation nor bypass session, ownership or policy checks.
#[laravel::test(app = invitation_app)]
async fn resend_checks_authority_before_fields(app: Application) -> laravel::Result<()> {
    let owner = common::inviter().await?;
    let login = owner.sign_in(&app).await?;

    let old = invite_as(&app, &login).await?;

    let id = Account::by_email(EMAIL).await?.id;

    let path = format!("/api/invitations/{id}/resend");

    let other = Account::verified().create().await?;

    common::assign_role(
        &other,
        "editors",
        &[roles::ManageRoles::PERMISSION, users::InviteUsers::PERMISSION],
    )
    .await?;

    app.post(&path).await.assert_unauthorized();

    app.post(&path)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    let other_login = other.sign_in(&app).await?;

    for field in ["email", "inviter_id", "roles", "expires_at"] {
        app.post(&path)
            .with_cookies_from(&login)
            .json(json!({field:"override"}))
            .await
            .assert_unprocessable();

        let denied = app
            .post(&path)
            .with_cookies_from(&other_login)
            .json(json!({field:"override"}))
            .await;

        denied.assert_forbidden();
        other.assert_authenticated(&denied);
    }

    app.post(format!("{path}?email=other"))
        .with_cookies_from(&login)
        .await
        .assert_unprocessable();

    for target in [owner.id, laravel::str::ulid()] {
        app.post(format!("/api/invitations/{target}/resend"))
            .with_cookies_from(&login)
            .await
            .assert_not_found();
    }

    db::table("user_roles")
        .filter(db::col("user_id").eq(owner.id))
        .delete()
        .await?;

    let revoked = app
        .post(&path)
        .with_cookies_from(&login)
        .json(json!({"roles":[]}))
        .await;

    revoked.assert_forbidden();
    owner.assert_authenticated(&revoked);

    app.assert_database_empty("invitation_resend_limits").await;

    common::assign_role(&owner, "recovered", &[users::InviteUsers::PERMISSION]).await?;

    accept(&app, &old, PASSWORD).await.assert_no_content();

    Ok(())
}

/// Recheck both requested grants, accept substitute sources and compare against the unchanged issue-time powers.
#[laravel::test(app = invitation_app)]
async fn resend_rechecks_staged_roles_without_refreshing_the_approval(app: Application) -> laravel::Result<()> {
    let owner = role_invitations::sponsor().await?;
    let login = owner.sign_in(&app).await?;
    let old = super::invite_with_roles(&app, &login, &["alpha", "extra"]).await?;

    let id = Account::by_email(EMAIL).await?.id;
    let path = format!("/api/invitations/{id}/resend");

    db::query!("DELETE FROM role_grant_rules WHERE source='sponsors' AND target='extra'")
        .unprepared()
        .await?;

    app.post(&path)
        .with_cookies_from(&login)
        .json(json!({"email":EMAIL}))
        .await
        .assert_forbidden();

    common::assign_role(&owner, "substitute", &[roles::GrantRoles::PERMISSION]).await?;

    db::query!("INSERT INTO role_grant_rules VALUES ('substitute','extra'); INSERT INTO role_permissions VALUES ('gamma','roles.manage')").unprepared().await?;

    app.post(&path).with_cookies_from(&login).await.assert_status(409);

    let original_code_is_current = db::default_connection()?
        .query(include_str!("../queries/invitation_code_matches.sql"))
        .bind(&old)
        .bind(id)
        .scalar::<bool>()
        .await?;

    assert_eq!(original_code_is_current, Some(true));

    db::query!("DELETE FROM role_permissions WHERE role='gamma'; UPDATE roles SET name='Renamed' WHERE key='alpha'")
        .unprepared()
        .await?;

    app.post(&path).with_cookies_from(&login).await.assert_status(202);

    app.assert_database_missing("user_roles", json!({"user_id":id})).await;

    let mailbox = mail::fake();

    deliver_pending().await?;

    let messages = mailbox.sent::<mail::Message>();

    let code = messages.first().unwrap().text().unwrap().lines().last().unwrap();

    accept(&app, &old, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    db::query!("INSERT INTO role_permissions VALUES ('gamma','roles.manage')")
        .unprepared()
        .await?;

    accept(&app, code, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    db::query!(
        "DELETE FROM role_permissions WHERE role='gamma'; INSERT INTO role_permissions VALUES ('gamma','users.list')"
    )
    .unprepared()
    .await?;

    accept(&app, code, PASSWORD).await.assert_no_content();

    let assigned = db::table("user_roles")
        .filter(db::col("user_id").eq(id))
        .order_by("role")
        .pluck::<String>("role")
        .await?;

    assert_eq!(assigned, ["alpha", "extra"]);

    Ok(())
}

/// A missing requested role requires a fresh invitation even though its grant rule disappeared too.
#[laravel::test(app = invitation_app)]
async fn a_missing_requested_role_conflicts_on_resend(app: Application) -> laravel::Result<()> {
    let owner = role_invitations::sponsor().await?;
    let login = owner.sign_in(&app).await?;

    super::invite_with_roles(&app, &login, &["extra"]).await?;

    let id = Account::by_email(EMAIL).await?.id;

    db::query!("DELETE FROM role_grant_rules WHERE target='extra'; DELETE FROM roles WHERE key='extra'")
        .unprepared()
        .await?;

    app.post(format!("/api/invitations/{id}/resend"))
        .with_cookies_from(&login)
        .await
        .assert_status(409);

    app.assert_database_empty("invitation_resend_limits").await;

    Ok(())
}

/// A new inviter cannot reset the rolling minute by cancelling and reusing an equivalent email.
#[laravel::test(app = invitation_app)]
async fn resend_allowance_follows_the_normalized_email(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let first = common::inviter().await?;
    let second = Account::verified().create().await?;

    common::assign_role(&second, "senders", &[users::InviteUsers::PERMISSION]).await?;

    let first_login = first.sign_in(&app).await?;
    let second_login = second.sign_in(&app).await?;
    let issue = |email: &str| json!({"name":"Recipient", "email":email});

    let issued = app
        .post("/api/invitations")
        .with_cookies_from(&first_login)
        .json(issue("Straße@example.test"))
        .await;

    issued.assert_status(201);

    let path = format!("/api/invitations/{}", issued.json()["id"].as_str().unwrap());

    app.post(format!("{path}/resend"))
        .with_cookies_from(&first_login)
        .await
        .assert_status(202);

    app.delete(&path)
        .with_cookies_from(&first_login)
        .await
        .assert_no_content();

    app.post(format!("{path}/resend"))
        .with_cookies_from(&first_login)
        .await
        .assert_not_found();

    let fresh = app
        .post("/api/invitations")
        .with_cookies_from(&second_login)
        .json(issue(" STRASSE@example.test "))
        .await;

    fresh.assert_status(201);

    let resend = format!("/api/invitations/{}/resend", fresh.json()["id"].as_str().unwrap());

    let ciphertext = db::table("invitations").value::<String>("encrypted_code").await?;

    // The next caller's application clock is ahead of the issuing worker's.
    app.travel(61.seconds());

    app.post(&resend)
        .with_cookies_from(&second_login)
        .await
        .assert_status(429)
        .assert_header("retry-after", "60");

    assert_eq!(
        db::table("invitations").value::<String>("encrypted_code").await?,
        ciphertext
    );

    db::query!("UPDATE invitation_resend_limits SET available_at = clock_timestamp()")
        .unprepared()
        .await?;

    app.post(&resend)
        .with_cookies_from(&second_login)
        .await
        .assert_status(202);

    Ok(())
}

/// A storage failure after rotation restores the old delivery and permits an immediate retry.
#[laravel::test(app = invitation_app)]
async fn resend_rolls_back_delivery_and_allowance_together(app: Application) -> laravel::Result<()> {
    let owner = common::inviter().await?;
    let login = owner.sign_in(&app).await?;

    let issued = app
        .post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"email":EMAIL,"name":"Invitee"}))
        .await;

    issued.assert_status(201);

    let path = format!("/api/invitations/{}/resend", issued.json()["id"].as_str().unwrap());

    let ciphertext = db::table("invitations").value::<String>("encrypted_code").await?;

    db::query!("CREATE FUNCTION fail_resend() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'simulated resend failure'; END $$;
                CREATE TRIGGER reject_rotation AFTER UPDATE ON invitations FOR EACH ROW EXECUTE FUNCTION fail_resend()").unprepared().await?;

    app.post(&path)
        .with_cookies_from(&login)
        .await
        .assert_internal_server_error();

    app.assert_database_empty("invitation_resend_limits").await;

    assert_eq!(
        db::table("invitations").value::<String>("encrypted_code").await?,
        ciphertext
    );

    db::query!("DROP TRIGGER reject_rotation ON invitations")
        .unprepared()
        .await?;

    app.post(path).with_cookies_from(&login).await.assert_status(202);

    Ok(())
}

/// If the allowance update affects no rows, the original delivered code must still work.
#[laravel::test(app = invitation_app)]
async fn a_skipped_allowance_update_rolls_back_the_rotation(app: Application) -> laravel::Result<()> {
    let owner = common::inviter().await?;
    let login = owner.sign_in(&app).await?;
    let original = invite_as(&app, &login).await?;
    let id = Account::by_email(EMAIL).await?.id;

    db::query!(
        "CREATE FUNCTION skip_allowance() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RETURN NULL; END $$;
         CREATE TRIGGER skip_allowance BEFORE UPDATE ON invitation_resend_limits
            FOR EACH ROW EXECUTE FUNCTION skip_allowance()"
    )
    .unprepared()
    .await?;

    app.post(format!("/api/invitations/{id}/resend"))
        .with_cookies_from(&login)
        .await
        .assert_not_found();

    app.assert_database_empty("invitation_resend_limits").await;

    app.assert_database_has(
        "invitations",
        json!({"user_id":id, "encrypted_code":null, "deliver_at":null}),
    )
    .await;

    accept(&app, &original, PASSWORD).await.assert_no_content();

    Ok(())
}

/// The first rotation gets the full minute even when both transactions wait for the allowance table.
#[laravel::test(app = invitation_app)]
async fn concurrent_resends_share_one_window_starting_at_rotation(fixture: Application) -> laravel::Result<()> {
    fixture.freeze_second();

    let owner = common::inviter().await?;
    let fixture_login = owner.sign_in(&fixture).await?;

    invite_as(&fixture, &fixture_login).await?;

    let id = Account::by_email(EMAIL).await?.id;
    let path = format!("/api/invitations/{id}/resend");

    let now = laravel::now().timestamp();

    let app = super::app_with_committed_invitation().await?;
    app.travel_to(now);

    app.scope(async || {
        let pool = sqlx::PgPool::connect(&test_postgres::database_url().await?).await?;

        let first_login = owner.sign_in(&app).await?;
        let second_login = owner.sign_in(&app).await?;
        let mut barrier = pool.begin().await?;

        sqlx::query("LOCK TABLE invitation_resend_limits IN SHARE MODE")
            .execute(&mut *barrier)
            .await?;

        let (first, second, released) = tokio::join!(
            app.post(&path).with_cookies_from(&first_login),
            app.post(&path).with_cookies_from(&second_login),
            async {
                super::wait_for_blocked_sessions(&pool, 2).await?;

                // Cross a whole database-clock second while both requests are waiting.
                tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

                Ok::<_, laravel::Error>(barrier.commit().await?)
            }
        );

        released?;

        let (success, limited) = if first.status().as_u16() == 202 {
            (first, second)
        } else {
            (second, first)
        };

        success.assert_status(202);
        limited.assert_status(429).assert_header("retry-after", "60");

        Ok(())
    })
    .await
}

/// Acceptance of the original code and its replacement contend for the same reservation.
#[laravel::test(app = invitation_app)]
async fn resend_races_acceptance_of_the_original_code(fixture: Application) -> laravel::Result<()> {
    let owner = common::inviter().await?;
    let fixture_login = owner.sign_in(&fixture).await?;

    let code = invite_as(&fixture, &fixture_login).await?;

    let id = Account::by_email(EMAIL).await?.id;

    let path = format!("/api/invitations/{id}/resend");

    let app = super::app_with_committed_invitation().await?;

    app.scope(async || {
        let login = owner.sign_in(&app).await?;

        let (resend, accepted) = super::race_on_pending_account(
            async { app.post(&path).with_cookies_from(&login).await },
            accept(&app, &code, PASSWORD),
        )
        .await?;

        if accepted.status().as_u16() == 204 {
            resend.assert_not_found();
            app.assert_database_empty("invitations").await;
            app.post(&path).with_cookies_from(&login).await.assert_not_found();
        } else {
            accepted.assert_unprocessable().assert_invalid(&["token"]);
            resend.assert_status(202);
            app.assert_database_has("users", json!({"id":id,"invitation_accepted_at":null}))
                .await;
        }

        Ok(())
    })
    .await
}

/// Cancellation can remove a rotated invitation, and a waiting resend cannot recreate it.
#[laravel::test(app = invitation_app)]
async fn resend_races_cancellation(fixture: Application) -> laravel::Result<()> {
    let owner = common::inviter().await?;
    let fixture_login = owner.sign_in(&fixture).await?;

    invite_as(&fixture, &fixture_login).await?;

    let pending = Account::by_email(EMAIL).await?;

    let path = format!("/api/invitations/{}", pending.id);
    let resend = format!("{path}/resend");

    let app = super::app_with_committed_invitation().await?;

    app.scope(async || {
        let login = owner.sign_in(&app).await?;
        let cancellation_login = owner.sign_in(&app).await?;

        let (rotated, cancelled) =
            super::race_on_pending_account(async { app.post(&resend).with_cookies_from(&login).await }, async {
                app.delete(&path).with_cookies_from(&cancellation_login).await
            })
            .await?;

        cancelled.assert_no_content();

        assert!(matches!(rotated.status().as_u16(), 202 | 404));

        app.assert_database_missing("users", json!({ "id": pending.id })).await;
        app.assert_database_empty("invitations").await;
        app.post(&resend).with_cookies_from(&login).await.assert_not_found();

        Ok(())
    })
    .await
}
