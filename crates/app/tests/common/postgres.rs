//! PostgreSQL fixtures shared by tests that exercise independent application instances.

use laravel::{Application, db};
use sqlx::{ConnectOptions, PgPool, postgres::PgConnectOptions};

/// Commits fixtures to the leased test database and returns its connection URL.
pub async fn commit_fixtures() -> laravel::Result<String> {
    db::query!("COMMIT").statement().await?;

    test_postgres::database_url().await
}

/// Commits owner fixtures and applies the same grants as local and CI databases.
pub async fn runtime_database() -> laravel::Result<PgConnectOptions> {
    let url = commit_fixtures().await?;
    let owner = PgPool::connect(&url).await?;

    // Roles are cluster-wide even though Laravel leases a separate database to each test.
    static PROVISION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    let guard = PROVISION.lock().await;

    sqlx::raw_sql(include_str!("../../database/postgres/development.sql"))
        .execute(&owner)
        .await?;

    drop(guard);

    sqlx::raw_sql(include_str!("../../database/postgres/grants.sql"))
        .execute(&owner)
        .await?;

    Ok(url.parse()?)
}

/// Boots the application without granting it migration or fixture privileges.
pub async fn application(database: &PgConnectOptions) -> laravel::Result<Application> {
    runtime(database.clone().username("laravel_app").password("web")).await
}

/// Uses the same encryption key across the HTTP process and delivery worker.
pub async fn runtime(database: PgConnectOptions) -> laravel::Result<Application> {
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
