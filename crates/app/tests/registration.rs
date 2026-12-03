//! Public account registration through the application's API and session guard.

use laravel::{auth::Auth, db, mail, prelude::*, testing::prelude::*};
use users::{AccountPassword, User, UserFactory};

/// Adds a test-only sign-in route using the application's database session guard.
fn registration_app() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>, Valid(input): Valid<Login>| {
                    User::sign_in(&auth, &input.email, input.password).await
                });
            });
        })
        .create()
}

/// Credentials submitted to the test sign-in route.
#[laravel::input]
#[validate(anyone)]
struct Login {
    /// Account to look up.
    email: String,

    /// Password to check.
    password: AccountPassword,
}

/// A guest chooses a password and must sign in separately to use the account.
#[laravel::test(app = registration_app)]
async fn a_guest_registers_one_unverified_roleless_account(app: Application) -> laravel::Result<()> {
    let mail = mail::fake();

    let password = format!(" {} ", "界".repeat(126));

    let response = app
        .post("/api/register")
        .json(json!({ "name": "  Reader  ", "email": " Reader@example.test ", "password": password }))
        .await;

    response.assert_status(201).assert_guest();

    let user = User::query().first_or_fail().await?;

    response.assert_exact_json(json!({
        "id": user.id, "name": "Reader", "email": "Reader@example.test", "roles": []
    }));

    assert_eq!(user.name, "Reader");
    assert!(user.email_verified_at.is_none());

    app.assert_database_count("users", 1).await;
    app.assert_database_count("user_roles", 0).await;

    mail.assert_nothing_sent();

    app.get("/api/users")
        .with_cookies_from(&response)
        .await
        .assert_unauthorized();

    app.post("/test/login")
        .json(json!({ "email": "Reader@example.test", "password": password }))
        .await
        .assert_ok()
        .assert_authenticated_as(&user);

    Ok(())
}

/// A session cookie identifies the caller before the registration body is validated.
#[laravel::test(app = registration_app)]
async fn a_signed_in_caller_keeps_their_session_and_cannot_register(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    let login = app
        .post("/test/login")
        .json(json!({ "email": user.email, "password": UserFactory::PASSWORD }))
        .await;

    login.assert_ok();

    let denied = app
        .post("/api/register")
        .with_cookies_from(&login)
        .json(json!({}))
        .await;

    denied.assert_forbidden().assert_authenticated_as(&user);

    app.get("/api/users")
        .with_cookies_from(&denied)
        .await
        .assert_authenticated_as(&user);

    app.assert_database_count("users", 1).await;

    Ok(())
}

/// Even empty or null values on an unexpected key are field errors.
#[laravel::test]
async fn registration_rejects_unknown_fields(app: Application) {
    for (key, value) in [
        ("roles", json!([])),
        ("roles", json!(["staff"])),
        ("nickname", json!(null)),
    ] {
        app.post("/api/register")
            .json(json!({ "name": "Reader", "email": "reader@example.test", "password": UserFactory::PASSWORD, (key): value }))
            .await
            .assert_unprocessable()
            .assert_invalid(&[key]);
    }

    app.assert_database_count("users", 0).await;
    app.assert_database_count("user_roles", 0).await;
}

/// All fields are required, and invalid input is reported on the submitted field.
#[laravel::test]
async fn invalid_registration_details_create_no_account(app: Application) {
    let cases = [
        (json!({}), vec!["name", "email", "password"]),
        (
            json!({ "name": "   ", "email": "not-an-email", "password": UserFactory::PASSWORD }),
            vec!["name", "email"],
        ),
        (
            json!({ "name": "界".repeat(256), "email": long_email(64), "password": UserFactory::PASSWORD }),
            vec!["name", "email"],
        ),
        (
            json!({ "name": "Reader", "email": "reader@example.test", "password": "界".repeat(14) }),
            vec!["password"],
        ),
        (
            json!({ "name": "Reader", "email": "reader@example.test", "password": "x".repeat(129) }),
            vec!["password"],
        ),
    ];
    for (client, (body, fields)) in (1u8..).zip(cases) {
        app.post("/api/register")
            .with_ip([192, 0, 2, client])
            .json(body)
            .await
            .assert_unprocessable()
            .assert_invalid(&fields);
    }

    app.assert_database_count("users", 0).await;
    app.assert_database_count("user_roles", 0).await;
}

/// Constructs an address of 254 or 255 characters with valid DNS labels.
fn long_email(local_length: usize) -> String {
    format!(
        "{}@{}.{}.{}",
        "a".repeat(local_length),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    )
}

/// Length limits apply to the trimmed name and email, and count Unicode characters.
#[laravel::test]
async fn registration_accepts_the_name_and_email_length_limits(app: Application) {
    app.post("/api/register")
        .json(json!({ "name": format!(" {} ", "界".repeat(255)), "email": format!(" {} ", long_email(63)), "password": " ".repeat(15) }))
        .await
        .assert_status(201);
}

/// A conflicting registration cannot change the existing account's credentials or assignments.
#[laravel::test(app = registration_app)]
async fn an_equivalent_email_preserves_the_existing_account(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().email("Reader@example.test").await?;

    db::table("user_roles")
        .insert(db::values! { user_id: user.id, role: "staff" })
        .await?;

    app.post("/api/register")
        .json(json!({ "name": "New name", "email": " READER@example.test ", "password": "different password" }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    app.assert_database_count("users", 1).await;

    app.assert_database_has("user_roles", json!({ "user_id": user.id, "role": "staff" }))
        .await;

    app.post("/test/login")
        .json(json!({ "email": user.email, "password": UserFactory::PASSWORD }))
        .await
        .assert_ok()
        .assert_authenticated_as(&user);

    Ok(())
}

/// Failed and successful submissions share the five attempts available to one IP in an hour.
#[laravel::test]
async fn registration_limits_attempts_for_a_full_hour_per_ip(app: Application) {
    app.freeze_time();

    let body = json!({ "name": "Reader", "email": "reader@example.test", "password": UserFactory::PASSWORD });

    app.post("/api/register").json(body).await.assert_status(201);

    for _ in 0..4 {
        app.post("/api/register").json(json!({})).await.assert_unprocessable();
    }

    app.travel(30.minutes());

    let other = json!({ "name": "Other", "email": "other@example.test", "password": UserFactory::PASSWORD });

    app.post("/api/register")
        .json(&other)
        .await
        .assert_status(429)
        .assert_header("retry-after", "1800");

    app.assert_database_count("users", 1).await;

    app.post("/api/register")
        .with_ip([203, 0, 113, 7])
        .json(other)
        .await
        .assert_status(201);

    app.travel(31.minutes());

    app.post("/api/register").json(json!({})).await.assert_unprocessable();
}
