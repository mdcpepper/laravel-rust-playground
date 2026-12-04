//! Guest acceptance of staff invitations delivered after staff creation.

use std::time::Duration;

use laravel::{
    db::{
        self,
        sqlx::{self, ConnectOptions, PgPool, Postgres},
    },
    mail,
    model::update,
    testing::{TestResponse, prelude::*},
};
use users::{User, UserFactory, invitations::deliver_pending};

#[path = "support/login.rs"]
mod login;

#[path = "support/staff.rs"]
mod staff;

/// Acceptance endpoint used by the recipient.
const ACCEPT: &str = "/api/staff-invitations/accept";

/// Recipient of a staff invitation.
const EMAIL: &str = "recipient@example.test";

/// Enables the mail fake to capture delivery and the test session guard to check sign-in.
fn invitation_app() -> Application {
    login::with_login(app::testing::configure())
        .with_env("MAIL_MAILER", "resend")
        .create()
}

/// Creates a staff account over HTTP and reads the code delivered to its recipient.
async fn invite(app: &Application) -> laravel::Result<String> {
    let mail = mail::fake();

    let manager = staff::manager().await?;

    app.post("/api/staff")
        .acting_as(&manager)
        .json(json!({ "name": "Recipient", "email": EMAIL, "roles": ["manager"] }))
        .await
        .assert_status(201);

    deliver_pending().await?;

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

/// Accepting verifies the invited email and keeps staff privileges available for a separate sign-in.
#[laravel::test(app = invitation_app)]
async fn a_guest_accepts_the_emailed_code_and_then_signs_in(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;
    let password = format!(" {} ", "界".repeat(126));

    let accepted = accept(&app, &code, &password).await;
    accepted.assert_no_content().assert_guest();

    app.get("/api/users")
        .with_cookies_from(&accepted)
        .await
        .assert_unauthorized();

    let user = User::query().filter(User::email.eq(EMAIL)).first_or_fail().await?;
    assert!(user.email_verified_at.is_some());

    let login = app
        .post("/test/login")
        .json(json!({ "email": EMAIL, "password": password }))
        .await;

    login.assert_ok().assert_authenticated_as(&user);

    app.get("/api/users").with_cookies_from(&login).await.assert_ok();

    app.post("/api/staff")
        .with_cookies_from(&login)
        .json(json!({ "name": "Colleague", "email": "colleague@example.test" }))
        .await
        .assert_status(201);

    Ok(())
}

/// A session cookie takes precedence over field validation and cannot consume the code.
#[laravel::test(app = invitation_app)]
async fn a_signed_in_caller_cannot_accept_for_someone_else(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;

    let caller = User::factory().create().await?;

    let login = app
        .post("/test/login")
        .json(json!({ "email": caller.email, "password": UserFactory::PASSWORD }))
        .await;

    login.assert_ok();

    for password in ["short", UserFactory::PASSWORD] {
        app.post(ACCEPT)
            .with_cookies_from(&login)
            .json(json!({ "token": code, "password": password }))
            .await
            .assert_forbidden()
            .assert_authenticated_as(&caller);
    }

    accept(&app, &code, UserFactory::PASSWORD).await.assert_no_content();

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

    let body = json!({ "token": code, "password": UserFactory::PASSWORD });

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
#[laravel::test(app = login::app_with_login)]
async fn acceptance_reports_missing_and_unexpected_fields(app: Application) {
    app.post(ACCEPT)
        .json(json!({}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["token", "password"]);

    app.post(ACCEPT)
        .json(json!({ "token": "unknown", "password": UserFactory::PASSWORD, "email": EMAIL }))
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

    let unknown = accept(&app, "unknown", UserFactory::PASSWORD).await;

    unknown.assert_unprocessable().assert_invalid(&["token"]);

    accept(&app, &code, UserFactory::PASSWORD)
        .await
        .assert_unprocessable()
        .assert_exact_json(unknown.json());

    let user = User::query().filter(User::email.eq(EMAIL)).first_or_fail().await?;

    assert!(user.email_verified_at.is_none());

    app.post("/test/login")
        .json(json!({ "email": EMAIL, "password": UserFactory::PASSWORD }))
        .await
        .assert_unprocessable()
        .assert_guest();

    Ok(())
}

/// Reassigning the invited address to another account cannot activate either account.
#[laravel::test(app = invitation_app)]
async fn the_code_requires_both_the_original_account_and_its_email(app: Application) -> laravel::Result<()> {
    let code = invite(&app).await?;

    let mut recipient = User::query().filter(User::email.eq(EMAIL)).first_or_fail().await?;

    update!(recipient {
        email: "changed@example.test"
    })
    .await?;

    let other = User::factory().unverified().create().email(EMAIL).await?;

    accept(&app, &code, "replacement password")
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    for user in [recipient, other] {
        let user = User::find_or_fail(user.id).await?;

        assert!(user.email_verified_at.is_none());

        app.post("/test/login")
            .json(json!({ "email": user.email, "password": "replacement password" }))
            .await
            .assert_unprocessable()
            .assert_guest();
    }

    app.assert_database_count("staff_invitations", 1).await;

    Ok(())
}

/// Two HTTP requests waiting on the same invitation can activate its account only once.
#[laravel::test(app = invitation_app)]
async fn concurrent_acceptances_allow_only_the_winning_password(fixture: Application) -> laravel::Result<()> {
    let code = invite(&fixture).await?;

    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        let pool = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

        let mut lock = pool.begin().await?;

        sqlx::query("SELECT user_id FROM staff_invitations WHERE email = $1 FOR UPDATE")
            .bind(EMAIL)
            .fetch_one(&mut *lock)
            .await?;

        let first = "first staff password";
        let second = "second staff password";

        let (first_response, second_response, released) =
            tokio::join!(accept(&app, &code, first), accept(&app, &code, second), async {
                wait_for_both_requests(&pool).await?;

                Ok::<_, laravel::Error>(lock.commit().await?)
            });

        released?;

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

        app.post("/test/login")
            .json(json!({ "email": EMAIL, "password": loser }))
            .await
            .assert_unprocessable()
            .assert_guest();

        app.post("/test/login")
            .json(json!({ "email": EMAIL, "password": winner }))
            .await
            .assert_ok();

        Ok(())
    })
    .await
}

/// Makes the fixture visible to independent HTTP transactions on Laravel's leased test database.
async fn app_with_committed_invitation() -> laravel::Result<Application> {
    let slot = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

    // Laravel rebuilds the leased database on its next use when a test commits its fixture.
    let mut fixture_connection = slot.acquire().await?;

    sqlx::query("COMMIT").execute(&mut *fixture_connection).await?;

    fixture_connection.close().await?;

    let builder = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", slot.connect_options().to_url_lossy().to_string())
        .with_env("CACHE_STORE", "memory");

    let app = login::with_login(builder).create();

    app.boot().await?;

    Ok(app)
}

/// Waits until both HTTP requests have reached PostgreSQL and are contending for the locked row.
async fn wait_for_both_requests(pool: &PgPool) -> laravel::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting = sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
            )
            .fetch_one(pool)
            .await?;

            if waiting == 2 {
                return Ok(());
            }

            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?
}
