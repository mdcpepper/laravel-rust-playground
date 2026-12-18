//! Database-backed account creation and email conflicts.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;

use std::time::Duration;

use accounts::Account;
use laravel::{db, testing::prelude::*, validation::InvalidInput};
#[path = "../../../tests/support/database_url.rs"]
mod connection;
use sqlx::{Connection, PgConnection};

use roles::RolesServiceProvider;
use users::{CreateAccountAction, NewAccount, User, UsersServiceProvider};

#[path = "../database/migrations/2026_12_03_000003_enforce_normalized_email_uniqueness.rs"]
mod email_index;

/// Boots the account schema in an isolated PostgreSQL test database.
fn accounts_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(UsersServiceProvider::default());
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .refresh_database()
        .create()
}

/// An unverified account with a credential that cannot authenticate.
fn account(email: &str) -> NewAccount {
    NewAccount {
        name: "Reader".into(),
        email: email.into(),
        password: "unusable".into(),
    }
}

/// The index covers legacy spellings even when both writers bypass the action.
#[laravel::test(app = accounts_app)]
async fn the_database_rejects_equivalent_account_emails(_app: Application) -> laravel::Result<()> {
    let mut tx = db::begin().await?;

    tx.query("DROP INDEX users_normalized_email_unique").statement().await?;

    let legacy = "\u{a0}\tStraße@Example.test\n";
    let stored = tx
        .scope(async |_| Account::verified().email(legacy).create().await)
        .await?;
    assert_eq!(stored.email, legacy);

    email_index::migrate(&mut tx).await?;

    let result = tx
        .scope(async |_| Account::verified().email("STRASSE@example.test").create().await)
        .await;

    tx.rollback().await?;

    assert!(
        result.err().as_ref().is_some_and(db::is_unique_violation),
        "expected the database to reject the equivalent address"
    );

    Ok(())
}

/// The losing insert waits for the winning transaction and returns a field error on commit.
#[laravel::test(app = accounts_app)]
async fn competing_account_creations_report_a_duplicate_email(app: Application) -> laravel::Result<()> {
    let create = app.resolve::<CreateAccountAction>().await;

    // A native session can commit while Laravel's refresh_database transactions stay open.
    let url = connection::database_url().await?;

    let mut connection = PgConnection::connect(&url).await?;

    let mut winner = connection.begin().await?;

    let id = laravel::str::ulid().to_string();

    sqlx::query(
        "INSERT INTO users (id, name, email, password) VALUES ($1, 'Reader', ' Race@Example.test ', 'unusable')",
    )
    .bind(&id)
    .execute(&mut *winner)
    .await?;

    let mut contender = db::begin().await?;

    let pid = contender.query("SELECT pg_backend_pid()").scalar::<i32>().await?;

    let commit_when_blocked = async {
        while !sqlx::query_scalar::<_, bool>("SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))")
            .bind(pid)
            .fetch_one(&mut *winner)
            .await?
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        winner.commit().await
    };

    let (loser, committed) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            create.execute(&mut contender, account("race@example.TEST")),
            commit_when_blocked
        )
    })
    .await?;

    committed?;

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&mut connection)
        .await?;

    contender.rollback().await?;

    assert_email_conflict(&loser);

    Ok(())
}

/// Exact duplicates are field errors too, while a distinct address can be stored.
#[laravel::test(app = accounts_app)]
async fn distinct_emails_create_separate_accounts(app: Application) -> laravel::Result<()> {
    let create = app.resolve::<CreateAccountAction>().await;

    let mut tx = db::begin().await?;

    let first = create.execute(&mut tx, account(" one@example.test ")).await?;
    let second = create.execute(&mut tx, account("two@example.test")).await?;

    assert_ne!(first.id, second.id);
    assert_eq!(first.email.as_str(), "one@example.test");
    assert_eq!(second.email.as_str(), "two@example.test");

    let duplicate = create.execute(&mut tx, account("one@example.test")).await;

    assert_email_conflict(&duplicate);

    tx.rollback().await
}

/// Checks the error that creation endpoints can return to the client.
fn assert_email_conflict(result: &laravel::Result<users::UserData>) {
    assert!(
        result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<InvalidInput>())
            .is_some_and(|invalid| invalid.errors().contains_key("email")),
        "expected an email validation error, got {result:?}"
    );
}

/// Unique constraints on other fields retain the underlying storage error.
#[laravel::test(app = accounts_app)]
async fn a_non_email_collision_is_a_storage_error(app: Application) -> laravel::Result<()> {
    let create = app.resolve::<CreateAccountAction>().await;

    let mut tx = db::begin().await?;

    tx.query("CREATE UNIQUE INDEX users_name_unique ON users (name)")
        .statement()
        .await?;

    create.execute(&mut tx, account("one@example.test")).await?;

    let result = create.execute(&mut tx, account("two@example.test")).await;

    assert_eq!(
        result.as_ref().err().and_then(kernel::database::constraint),
        Some("users_name_unique")
    );

    tx.rollback().await
}
