//! Global accounts through the production HTTP stack and restricted PostgreSQL logins.

pub mod common;

use laravel::{mail, testing::prelude::*};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};

use test_accounts::{Account, PASSWORD};

/// Commits owner fixtures and applies the same grants as local and CI databases.
async fn runtime_database() -> laravel::Result<PgConnectOptions> {
    let url = common::postgres::commit_fixtures().await?;
    let owner = PgPool::connect(&url).await?;

    // Roles are cluster-wide even though Laravel leases a separate database to each test.
    static PROVISION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    let guard = PROVISION.lock().await;

    sqlx::raw_sql(include_str!("../database/postgres/development.sql"))
        .execute(&owner)
        .await?;

    drop(guard);

    sqlx::raw_sql(include_str!("../database/postgres/grants.sql"))
        .execute(&owner)
        .await?;

    Ok(url.parse()?)
}

/// Boots the application without granting it migration or fixture privileges.
async fn application(database: &PgConnectOptions) -> laravel::Result<Application> {
    runtime(database.clone().username("laravel_app").password("web")).await
}

/// Uses the same encryption key across the HTTP process and delivery worker.
async fn runtime(database: PgConnectOptions) -> laravel::Result<Application> {
    let url = database.to_url_lossy();

    let app = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", url.as_str())
        .with_env("APP_KEY", "0123456789abcdef0123456789abcdef")
        .with_env("MAIL_MAILER", "resend")
        .with_env("SESSION_ENCRYPT", "true")
        .with_env("SESSION_DRIVER", "database")
        .with_env("CACHE_STORE", "database")
        .with_env("BCRYPT_ROUNDS", "4")
        .create();

    app.boot().await?;

    Ok(app)
}

/// A guest registers globally and can restore a session before email verification.
#[laravel::test(app = common::create)]
async fn registration_and_sign_in_use_only_runtime_privileges(fixtures: Application) -> laravel::Result<()> {
    let database = runtime_database().await?;
    let app = application(&database).await?;

    let email = "Reader@example.test";

    let restored = app
        .scope(async || {
            let body = json!({"name":"Reader","email":email,"password":PASSWORD});
            let registered = app.post("/api/register").json(&body).await;

            registered
                .assert_status(201)
                .assert_guest()
                .assert_json_path("roles", json!([]));

            app.get("/api/users")
                .with_cookies_from(&registered)
                .await
                .assert_unauthorized();

            app.post("/api/register")
                .json(json!({"name":"Other","email":" READER@example.test ","password":PASSWORD}))
                .await
                .assert_unprocessable()
                .assert_invalid(&["email"]);

            let credentials = json!({"email":" reader@example.TEST ","password":PASSWORD});

            app.post("/api/sessions")
                .header("sec-fetch-site", "cross-site")
                .json(&credentials)
                .await
                .assert_forbidden()
                .assert_guest();

            app.post("/api/sessions")
                .json(json!({"email":email,"password":"wrong password"}))
                .await
                .assert_unprocessable()
                .assert_invalid(&["email"])
                .assert_guest();

            let login = app.post("/api/sessions").json(credentials).await;
            login.assert_no_content();

            let restored = app.get("/api/users").with_cookies_from(&login).await;
            restored.assert_forbidden();

            restored
        })
        .await;

    let account = Account::by_email(email).await?;
    account.assert_authenticated(&restored);

    fixtures.assert_database_count("users", 1).await;
    fixtures.assert_database_empty("user_roles").await;

    assert!(account.email_verified_at.is_none());

    Ok(())
}

/// A pending account with a working password and an old session stays ineligible
/// even when the runtime cannot see any invitations.
#[laravel::test(app = common::create)]
async fn hidden_invitations_cannot_change_account_eligibility(fixtures: Application) -> laravel::Result<()> {
    use laravel::{db, hash::PasswordHash, model::FillValue};
    use users::AccountPassword;

    let inviter = common::inviter().await?;
    let login = inviter.sign_in(&fixtures).await?;
    let email = "pending@example.test";

    fixtures
        .post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"name":"Pending","email":email}))
        .await
        .assert_created();

    let pending = Account::by_email(email).await?;
    fixtures.assert_database_count("invitations", 1).await;
    let registered = Account::unverified().create().await?;
    let password = FillValue::<PasswordHash>::fill(AccountPassword::from(PASSWORD)).await?;

    db::table("users")
        .filter(db::col("id").eq(pending.id))
        .update(db::values! {password: password, invitation_accepted_at: laravel::now().timestamp()})
        .await?;

    let database = runtime_database().await?;
    let app = application(&database).await?;
    let owner = PgPool::connect_with(database).await?;

    // The fixture owner bypasses RLS. Run the view and both lookups as the migration login.
    sqlx::raw_sql(
        "ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
         ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
         GRANT SELECT ON users, invitations TO laravel_migrator;
         ALTER VIEW active_users OWNER TO laravel_migrator;
         ALTER PROCEDURE login_credentials(text) OWNER TO laravel_migrator;
         ALTER PROCEDURE session_credentials(text) OWNER TO laravel_migrator;",
    )
    .execute(&owner)
    .await?;

    app.scope(async || {
        app.assert_database_empty("invitations").await;

        let old_session = pending.sign_in(&app).await?;

        sqlx::query("UPDATE users SET invitation_accepted_at = NULL WHERE id = $1")
            .bind(pending.id.to_string())
            .execute(&owner)
            .await?;

        app.post("/api/sessions")
            .json(json!({"email":email,"password":PASSWORD}))
            .await
            .assert_unprocessable()
            .assert_invalid(&["email"])
            .assert_guest();

        app.get("/api/users")
            .with_cookies_from(&old_session)
            .await
            .assert_unauthorized();

        let login = registered.sign_in(&app).await?;
        let restored = app.get("/api/users").with_cookies_from(&login).await;

        restored.assert_forbidden();
        registered.assert_authenticated(&restored);

        Ok::<_, laravel::Error>(())
    })
    .await
}

/// Both runtime logins must be unable to acquire owner privileges or scan secrets.
#[laravel::test(app = common::create)]
async fn runtime_roles_cannot_bypass_isolation_or_read_credentials_in_bulk(
    _fixtures: Application,
) -> laravel::Result<()> {
    let database = runtime_database().await?;

    for (role, password) in [("laravel_app", "web"), ("laravel_worker", "worker")] {
        let pool = PgPool::connect_with(database.clone().username(role).password(password)).await?;
        let current: String = sqlx::query_scalar("SELECT current_user::text").fetch_one(&pool).await?;

        assert_eq!(current, role);

        let unsafe_role: bool = sqlx::query_scalar(include_str!("queries/unsafe_runtime_role.sql"))
            .fetch_one(&pool)
            .await?;

        assert!(!unsafe_role, "{role} has privileged access");

        if role == "laravel_app" {
            sqlx::query("SELECT id FROM role_grant_recipients FOR SHARE")
                .execute(&pool)
                .await?;
        }

        for query in [
            "UPDATE role_grant_recipients SET id = id",
            "SELECT password FROM users",
            "SELECT remember_token FROM users",
            "SELECT digest FROM personal_access_tokens",
            "SELECT encrypted_code FROM invitations",
            "SELECT token_hash FROM invitations",
            "SET ROLE laravel_migrator",
            "SET ROLE postgres",
        ] {
            let error = sqlx::query(query).execute(&pool).await.unwrap_err();

            assert_eq!(
                error.as_database_error().unwrap().code().as_deref(),
                Some("42501"),
                "{role}: {query}"
            );
        }
    }

    Ok(())
}

/// Invalid requests consume the PostgreSQL-backed attempt slots before credential checks.
#[laravel::test(app = common::create)]
async fn runtime_sign_in_and_registration_are_throttled(_fixtures: Application) -> laravel::Result<()> {
    let user = Account::verified().create().await?;
    let database = runtime_database().await?;
    let app = application(&database).await?;

    app.scope(async || {
        app.freeze_second();

        for (url, attempts, retry) in [("/api/register", 5, "3600"), ("/api/sessions", 10, "60")] {
            for _ in 0..attempts {
                app.post(url).json(json!({})).await.assert_unprocessable();
            }

            app.post(url)
                .json(json!({"email":user.email, "password":PASSWORD}))
                .await
                .assert_status(429)
                .assert_header("retry-after", retry);
        }

        app.post("/api/credential-tokens")
            .json(json!({}))
            .await
            .assert_status(429);

        app.travel(1.minutes());
        user.sign_in(&app).await?;

        Ok::<_, laravel::Error>(())
    })
    .await
}

/// The worker can deliver a reservation, and only acceptance enables its account.
#[laravel::test(app = common::create)]
async fn runtime_logins_preserve_invitation_activation(_fixtures: Application) -> laravel::Result<()> {
    let inviter = common::inviter().await?;
    let database = runtime_database().await?;
    let app = application(&database).await?;
    let email = "recipient@example.test";

    app.scope(async || {
        let login = inviter.sign_in(&app).await?;

        app.post("/api/invitations")
            .with_cookies_from(&login)
            .json(json!({"name":"Recipient","email":email}))
            .await
            .assert_created();

        Ok::<_, laravel::Error>(())
    })
    .await?;

    let worker = runtime(database.username("laravel_worker").password("worker")).await?;
    let code = worker
        .scope(async || {
            let mail = mail::fake();

            users::invitations::deliver_pending().await?;

            let messages = mail.sent::<mail::Message>();
            assert_eq!(messages.len(), 1);

            let message = messages.first().unwrap();
            assert!(message.has_to(email));

            Ok::<_, laravel::Error>(message.text().unwrap().lines().last().unwrap().to_owned())
        })
        .await?;

    app.scope(async || {
        app.post("/api/invitations/accept")
            .json(json!({"token":code,"password":PASSWORD}))
            .await
            .assert_no_content()
            .assert_guest();

        app.post("/api/sessions")
            .json(json!({"email":email,"password":PASSWORD}))
            .await
            .assert_no_content();
    })
    .await;

    Ok(())
}

/// A restricted application can resolve a bearer digest without scanning token secrets.
#[laravel::test(app = common::create)]
async fn runtime_can_authenticate_a_scoped_credential(_fixtures: Application) -> laravel::Result<()> {
    let reader = Account::verified().create().await?;

    common::assign_role(&reader, "readers", &[users::ListUsers::PERMISSION]).await?;

    let database = runtime_database().await?;
    let app = application(&database).await?;

    app.scope(async || {
        let issued = app
            .post("/api/credential-tokens")
            .json(json!({"email":reader.email, "password":PASSWORD, "scopes":["users.list"]}))
            .await;

        issued.assert_created();

        let token = issued.json()["token"].as_str().unwrap().to_owned();

        app.get("/api/users")
            .header("authorization", format!("Bearer {token}"))
            .await
            .assert_ok()
            .assert_json_fragment(json!({"id":reader.id}));
    })
    .await;

    Ok(())
}
