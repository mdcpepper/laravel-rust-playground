//! Guest acceptance of account invitations sent by email.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;

#[path = "invitation_acceptance/roles.rs"]
mod role_invitations;

#[path = "invitation_acceptance/resends.rs"]
mod resends;

use accounts::Account;
use laravel::{
    db, mail,
    prelude::route,
    testing::{TestResponse, prelude::*},
};
use sqlx::{PgPool, Postgres};
use users::{
    AcceptInvitationAction, AccountPassword, RegisterUserAction,
    http::handlers::{Users, sessions},
    invitations::deliver_pending,
};

#[path = "support/locks.rs"]
mod locks;
#[path = "support/postgres.rs"]
mod postgres;
#[path = "support/sessions.rs"]
mod session_fixtures;
use locks::wait_for_blocked_sessions;

#[path = "support/inviters.rs"]
mod invite_fixtures;

/// Acceptance endpoint used by the recipient.
const ACCEPT: &str = "/api/invitations/accept";

/// Recipient of an account invitation.
const EMAIL: &str = "recipient@example.test";

/// Locks only the recipient's account in a separate transaction.
const LOCK_ACCOUNT: &str = "SELECT id FROM users WHERE email = $1 FOR UPDATE";

/// Locks only the code that acceptance must consume.
const LOCK_INVITATION: &str = "SELECT user_id FROM invitations WHERE email = $1 FOR UPDATE";

/// Enables the mail fake to capture delivery and database sessions for sign-in.
fn invitation_app() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_env("MAIL_MAILER", "resend")
        .create()
}

/// Signs in a fresh inviter and reads the code sent to the recipient.
///
/// # Errors
///
/// Returns a fixture, sign-in or delivery error.
///
/// # Panics
///
/// Panics if sign-in or invitation creation fails an assertion, or the email has no code.
async fn invite(app: &Application) -> laravel::Result<String> {
    let login = invite_fixtures::inviter().await?.sign_in(app).await?;
    invite_as(app, &login).await
}

/// Issues a roleless invitation with the given session.
///
/// # Errors
///
/// Returns a delivery error or timeout.
///
/// # Panics
///
/// Panics if the server rejects the invitation or the recipient gets no code.
async fn invite_as(app: &Application, login: &TestResponse) -> laravel::Result<String> {
    invite_with_roles(app, login, &[]).await
}

/// Issues the selected roles and returns the code from the private delivery.
///
/// # Errors
///
/// Returns a delivery error or timeout.
///
/// # Panics
///
/// Panics if the server rejects the invitation or the recipient gets no code.
async fn invite_with_roles(app: &Application, login: &TestResponse, roles: &[&str]) -> laravel::Result<String> {
    let mail = mail::fake();

    app.post("/api/invitations")
        .with_cookies_from(login)
        .json(json!({ "name": "Recipient", "email": EMAIL, "roles":roles }))
        .await
        .assert_status(201);

    // A due, unlocked invitation must make progress on the first delivery batch.
    tokio::time::timeout(std::time::Duration::from_secs(10), deliver_pending()).await??;

    let messages = mail.sent::<mail::Message>();
    let message = messages.iter().find(|message| message.has_to(EMAIL)).unwrap();

    Ok(message.text().unwrap().lines().last().unwrap().to_owned())
}

/// Submits a code and chosen password as a guest.
async fn accept(app: &Application, token: &str, password: &str) -> TestResponse {
    app.post(ACCEPT)
        .json(json!({ "token": token, "password": password }))
        .await
}

/// The caller can roll back both registration and acceptance, then retry the same invitation.
#[laravel::test(app = invitation_app)]
async fn registration_and_acceptance_roll_back_with_the_callers_transaction(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;

    let register = app.resolve::<RegisterUserAction>().await;
    let accept_invitation = app.resolve::<AcceptInvitationAction>().await;

    let registration_password = AccountPassword::from(accounts::PASSWORD).hash().await?;
    let invitee_password = AccountPassword::from(accounts::PASSWORD).hash().await?;

    let mut tx = db::begin().await?;

    let registered = register
        .execute(
            &mut tx,
            "Guest".into(),
            "guest@example.test".into(),
            registration_password,
        )
        .await?;

    accept_invitation.execute(&mut tx, &code, invitee_password).await?;

    tx.rollback().await?;

    app.assert_database_missing("users", json!({ "id": registered.id }))
        .await;

    app.assert_database_has("users", json!({ "email": EMAIL, "invitation_accepted_at": null }))
        .await;

    accept(&app, &code, accounts::PASSWORD).await.assert_no_content();

    Ok(())
}

/// Accepting verifies the invited email and permits a separate sign-in as a roleless account.
#[laravel::test(app = invitation_app)]
async fn a_guest_accepts_the_emailed_code_and_then_signs_in(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let code = invite(&app).await?;

    app.travel(1.hours());

    let password = format!(" {} ", "界".repeat(126));

    let accepted = accept(&app, &code, &password).await;
    accepted.assert_no_content().assert_guest();

    app.get(route!(Users::index)?)
        .with_cookies_from(&accepted)
        .await
        .assert_unauthorized();

    let user = Account::by_email(EMAIL).await?;

    assert!(user.email_verified_at.is_some());
    assert_eq!(user.invitation_accepted_at, Some(laravel::now().timestamp()));

    app.assert_database_missing("invitations", json!({ "user_id": user.id }))
        .await;

    app.assert_database_missing("user_roles", json!({ "user_id": user.id }))
        .await;

    let login = app
        .post(route!(sessions::store)?)
        .json(json!({ "email": EMAIL, "password": password }))
        .await;

    login.assert_no_content();
    user.assert_authenticated(&login);

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_forbidden();

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({ "name": "Colleague", "email": "colleague@example.test" }))
        .await
        .assert_forbidden();

    Ok(())
}

/// A session cookie takes precedence over field validation and cannot consume the code.
#[laravel::test(app = invitation_app)]
async fn a_signed_in_caller_cannot_accept_for_someone_else(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;

    let caller = Account::verified().create().await?;

    let login = caller.sign_in(&app).await?;

    for password in ["short", accounts::PASSWORD] {
        let denied = app
            .post(ACCEPT)
            .with_cookies_from(&login)
            .json(json!({ "token": code, "password": password }))
            .await;
        denied.assert_forbidden();
        caller.assert_authenticated(&denied);
    }

    accept(&app, &code, accounts::PASSWORD).await.assert_no_content();

    Ok(())
}

/// Ten attempts occupy an IP's slots for the full minute, including attempts with invalid fields.
#[laravel::test(app = invitation_app)]
async fn throttling_preserves_the_invitation_for_a_retry(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let code = invite(&app).await?;

    for _ in 0..10 {
        app.post(ACCEPT).json(json!({})).await.assert_unprocessable();
    }

    app.travel(30.seconds());

    let body = json!({ "token": code, "password": accounts::PASSWORD });

    app.post(ACCEPT)
        .json(&body)
        .await
        .assert_status(429)
        .assert_header("retry-after", "30");

    app.post(ACCEPT)
        .with_ip([203, 0, 113, 2])
        .json(json!({}))
        .await
        .assert_unprocessable();

    app.travel(30.seconds());

    app.post(ACCEPT).json(body).await.assert_no_content();

    Ok(())
}

/// Guests supply the code and password, and cannot override the target account or email.
#[laravel::test(app = session_fixtures::session_app)]
async fn acceptance_reports_missing_and_unexpected_fields(app: Application) {
    app.post(ACCEPT)
        .json(json!({}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["token", "password"]);

    app.post(ACCEPT)
        .json(json!({ "token": "unknown", "password": accounts::PASSWORD, "email": EMAIL }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);
}

/// Password length counts Unicode characters and validation leaves the code usable.
#[laravel::test(app = invitation_app)]
async fn a_guest_can_correct_the_password_and_retry(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;

    for password in ["界".repeat(14), "x".repeat(129)] {
        accept(&app, &code, &password)
            .await
            .assert_unprocessable()
            .assert_invalid(&["password"]);
    }

    accept(&app, &code, &"界".repeat(15)).await.assert_no_content();

    Ok(())
}

/// A code at its expiry instant gives the same token error as an unknown code.
#[laravel::test(app = invitation_app)]
async fn expired_and_unknown_codes_leave_the_account_inactive(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let code = invite(&app).await?;

    app.travel(48.hours());

    let unknown = accept(&app, "unknown", accounts::PASSWORD).await;

    unknown.assert_unprocessable().assert_invalid(&["token"]);

    accept(&app, &code, accounts::PASSWORD)
        .await
        .assert_unprocessable()
        .assert_exact_json(unknown.json());

    let user = Account::by_email(EMAIL).await?;

    assert!(user.email_verified_at.is_none());
    assert!(user.invitation_accepted_at.is_none());

    app.post(route!(sessions::store)?)
        .json(json!({ "email": EMAIL, "password": accounts::PASSWORD }))
        .await
        .assert_unprocessable()
        .assert_guest();

    Ok(())
}

/// A revoked inviter cannot activate the account, and deleting that inviter leaves the same token error.
#[laravel::test(app = invitation_app)]
async fn acceptance_requires_the_original_inviters_current_permission(app: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;
    let login = inviter.sign_in(&app).await?;
    let code = invite_as(&app, &login).await?;
    let unknown = accept(&app, "unknown", accounts::PASSWORD).await;

    unknown.assert_unprocessable().assert_invalid(&["token"]);

    db::table("user_roles")
        .filter(db::col("user_id").eq(inviter.id))
        .delete()
        .await?;

    accept(&app, &code, accounts::PASSWORD)
        .await
        .assert_unprocessable()
        .assert_exact_json(unknown.json());

    db::table("users").filter(db::col("id").eq(inviter.id)).delete().await?;

    accept(&app, &code, accounts::PASSWORD)
        .await
        .assert_unprocessable()
        .assert_exact_json(unknown.json());

    app.assert_database_has(
        "users",
        json!({ "email": EMAIL, "invitation_accepted_at": null, "email_verified_at": null }),
    )
    .await;

    app.assert_database_has("invitations", json!({ "email": EMAIL, "inviter_id": null }))
        .await;

    Ok(())
}

/// A code issued for an account requires it to remain pending.
#[laravel::test(app = invitation_app)]
async fn an_existing_account_cannot_be_activated_again(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let code = invite(&app).await?;

    let recipient = Account::by_email(EMAIL).await?;

    let accepted_at = laravel::now().timestamp();

    db::table("users")
        .filter(db::col("id").eq(recipient.id))
        .update(db::values! { invitation_accepted_at: accepted_at })
        .await?;

    accept(&app, &code, accounts::PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    let user = Account::by_id(recipient.id).await?;

    assert!(user.email_verified_at.is_none());
    assert_eq!(user.invitation_accepted_at, Some(accepted_at));

    app.assert_database_has("invitations", json!({ "user_id": recipient.id }))
        .await;

    Ok(())
}

/// Reassigning the invited address to another account cannot activate either account.
#[laravel::test(app = invitation_app)]
async fn the_code_requires_both_the_original_account_and_its_email(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;

    let recipient = Account::by_email(EMAIL).await?;

    db::table("users")
        .filter(db::col("id").eq(recipient.id))
        .update(db::values! { email: "changed@example.test" })
        .await?;

    let other = Account::unverified().email(EMAIL).create().await?;

    accept(&app, &code, "replacement password")
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    for user in [recipient, other] {
        let user = Account::by_id(user.id).await?;

        assert!(user.email_verified_at.is_none());

        app.post(route!(sessions::store)?)
            .json(json!({ "email": user.email, "password": "replacement password" }))
            .await
            .assert_unprocessable()
            .assert_guest();
    }

    app.assert_database_count("invitations", 1).await;

    Ok(())
}

/// Two HTTP requests waiting on the same pending account can activate its account only once.
#[laravel::test(app = invitation_app)]
async fn concurrent_acceptances_allow_only_the_winning_password(fixture: Application) -> laravel::Result<()> {
    let code = role_invitations::sponsored_invitation(&fixture, &["alpha"]).await?;

    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        let first = "first invitation password";
        let second = "second invitation password";

        let (first_response, second_response) =
            race_on_pending_account(accept(&app, &code, first), accept(&app, &code, second)).await?;

        let (accepted, rejected, winner, loser) = if first_response.status().as_u16() == 204 {
            (first_response, second_response, first, second)
        } else {
            (second_response, first_response, second, first)
        };

        accepted.assert_no_content().assert_guest();

        rejected.assert_unprocessable().assert_invalid(&["token"]);

        let unknown = accept(&app, "unknown", loser).await;

        unknown.assert_unprocessable().assert_exact_json(rejected.json());

        accept(&app, &code, loser)
            .await
            .assert_unprocessable()
            .assert_exact_json(rejected.json());

        app.post(route!(sessions::store)?)
            .json(json!({ "email": EMAIL, "password": loser }))
            .await
            .assert_unprocessable()
            .assert_guest();

        let recipient = Account::by_email(EMAIL).await?;

        let login = app
            .post(route!(sessions::store)?)
            .json(json!({ "email": EMAIL, "password": winner }))
            .await;
        login.assert_no_content();
        recipient.assert_authenticated(&login);

        assert_eq!(
            db::table("user_roles")
                .filter(db::col("user_id").eq(recipient.id))
                .pluck::<String>("role")
                .await?,
            ["alpha"]
        );

        Ok(())
    })
    .await
}

/// Acceptance and withdrawal contend for the same pending account. Only one may commit.
#[laravel::test(app = invitation_app)]
async fn cancellation_and_acceptance_have_one_winner(fixture: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;

    let fixture_login = inviter.sign_in(&fixture).await?;
    let code = invite_as(&fixture, &fixture_login).await?;

    let pending = Account::by_email(EMAIL).await?;

    let path = format!("/api/invitations/{}", pending.id);

    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        let login = inviter.sign_in(&app).await?;
        let (accepted, cancelled) = race_on_pending_account(accept(&app, &code, accounts::PASSWORD), async {
            app.delete(&path).with_cookies_from(&login).await
        })
        .await?;

        if accepted.status().as_u16() == 204 {
            cancelled.assert_not_found();

            let recipient = Account::by_id(pending.id).await?;

            assert!(recipient.invitation_accepted_at.is_some());
        } else {
            accepted.assert_unprocessable().assert_invalid(&["token"]);
            cancelled.assert_no_content();
            app.assert_database_missing("users", json!({ "id": pending.id })).await;
        }

        app.assert_database_empty("invitations").await;
        app.delete(&path).with_cookies_from(&login).await.assert_not_found();

        Ok(())
    })
    .await
}

/// Registration, re-invitation, acceptance and resend wait on a reservation as its deadline passes.
#[laravel::test(app = invitation_app)]
async fn competing_requests_at_expiry_leave_one_fresh_account(fixture: Application) -> laravel::Result<()> {
    fixture.freeze_second();

    let inviter = invite_fixtures::inviter().await?;

    let fixture_login = inviter.sign_in(&fixture).await?;
    let code = invite_as(&fixture, &fixture_login).await?;

    let pending = Account::by_email(EMAIL).await?;

    let expires_at = laravel::now().plus(48.hours()).timestamp();

    let app = app_with_committed_invitation().await?;
    app.travel_to(expires_at.checked_sub(1.seconds())?);

    app.scope(async || {
        let pool = sqlx::PgPool::connect(&crate::postgres::database_url().await?).await?;
        let invite_login = inviter.sign_in(&app).await?;
        let resend_login = inviter.sign_in(&app).await?;
        let lock = lock_row(&pool, LOCK_ACCOUNT).await?;

        let registration = app.post("/api/register").json(json!({
            "name": "Registrant", "email": EMAIL, "password": accounts::PASSWORD
        }));

        let invitation = app
            .post("/api/invitations")
            .with_cookies_from(&invite_login)
            .json(json!({
                "name": "Replacement", "email": EMAIL.to_uppercase()
            }));

        let (registered, invited, accepted, resent, released) = tokio::join!(
            async { registration.await },
            async { invitation.await },
            accept(&app, &code, accounts::PASSWORD),
            async {
                app.post(format!("/api/invitations/{}/resend", pending.id))
                    .with_cookies_from(&resend_login)
                    .await
            },
            async {
                wait_for_blocked_sessions(&pool, 4).await?;

                app.travel_to(expires_at);

                Ok::<_, laravel::Error>(lock.commit().await?)
            }
        );

        released?;

        accepted.assert_unprocessable().assert_invalid(&["token"]);

        resent.assert_not_found();

        let (winner, duplicate, invitations) = if registered.status().as_u16() == 201 {
            (registered, invited, 0)
        } else {
            (invited, registered, 1)
        };

        winner.assert_status(201);

        duplicate.assert_unprocessable().assert_invalid(&["email"]);

        let id = winner.json()["id"].clone();

        app.assert_database_has("users", json!({"id": id})).await;
        app.assert_database_missing("users", json!({ "id": pending.id })).await;
        app.assert_database_count("users", 2).await;
        app.assert_database_count("invitations", invitations).await;

        Ok(())
    })
    .await
}

/// A code that expires while acceptance waits on the account lock leaves the account pending.
#[laravel::test(app = invitation_app)]
async fn acceptance_rechecks_expiry_after_waiting_for_the_account(fixture: Application) -> laravel::Result<()> {
    assert_expiry_after_lock_wait(&fixture, LOCK_ACCOUNT).await
}

/// A code that expires while acceptance waits on the invitation lock cannot be consumed.
#[laravel::test(app = invitation_app)]
async fn acceptance_rechecks_expiry_after_waiting_for_the_invitation(fixture: Application) -> laravel::Result<()> {
    assert_expiry_after_lock_wait(&fixture, LOCK_INVITATION).await
}

/// Advances to the expiry instant once PostgreSQL confirms the acceptance request is blocked.
async fn assert_expiry_after_lock_wait(fixture: &Application, lock_query: &'static str) -> laravel::Result<()> {
    fixture.freeze_second();

    let code = invite(fixture).await?;
    let expires_at = laravel::now().plus(48.hours()).timestamp();
    let app = app_with_committed_invitation().await?;

    app.travel_to(expires_at.checked_sub(1.seconds())?);

    app.scope(async || {
        let pool = sqlx::PgPool::connect(&crate::postgres::database_url().await?).await?;
        let lock = lock_row(&pool, lock_query).await?;

        let (response, released) = tokio::join!(accept(&app, &code, accounts::PASSWORD), async {
            wait_for_blocked_sessions(&pool, 1).await?;
            app.travel_to(expires_at);
            Ok::<_, laravel::Error>(lock.commit().await?)
        });

        released?;

        response
            .assert_unprocessable()
            .assert_invalid(&["token"])
            .assert_guest();

        let recipient = Account::by_email(EMAIL).await?;

        assert!(recipient.email_verified_at.is_none());
        assert!(recipient.invitation_accepted_at.is_none());

        app.assert_database_has("invitations", json!({ "user_id": recipient.id }))
            .await;

        Ok(())
    })
    .await
}

/// Makes the fixture visible to independent HTTP transactions on Laravel's leased test database.
async fn app_with_committed_invitation() -> laravel::Result<Application> {
    let app = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", postgres::commit_fixtures().await?)
        .with_env("CACHE_STORE", "memory")
        .with_env("SESSION_DRIVER", "database")
        .create();

    app.boot().await?;

    Ok(app)
}

/// Releases the pending account row when both requests are waiting on the database.
///
/// # Errors
///
/// Returns a database error if the lock cannot be acquired or released, or a wait error
/// if the two requests cannot be observed blocking before the timeout.
async fn race_on_pending_account(
    first: impl Future<Output = TestResponse>,
    second: impl Future<Output = TestResponse>,
) -> laravel::Result<(TestResponse, TestResponse)> {
    let pool = sqlx::PgPool::connect(&crate::postgres::database_url().await?).await?;

    let lock = lock_row(&pool, LOCK_ACCOUNT).await?;

    let release = async move {
        wait_for_blocked_sessions(&pool, 2).await?;

        Ok::<_, laravel::Error>(lock.commit().await?)
    };

    let (first, second, released) = tokio::join!(first, second, release);

    released?;

    Ok((first, second))
}

/// Holds the selected row so independently submitted acceptances have to wait.
async fn lock_row(pool: &PgPool, query: &'static str) -> laravel::Result<sqlx::Transaction<'static, Postgres>> {
    let mut lock = pool.begin().await?;

    sqlx::query(query).bind(EMAIL).fetch_one(&mut *lock).await?;

    Ok(lock)
}
