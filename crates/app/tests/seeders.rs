//! Feature coverage for the application seeder.

pub mod common;

use laravel::testing::prelude::*;

use app::seeders;
use test_accounts::Account;

/// The default seeder creates one verified sample account and assigns no roles.
#[laravel::test(app = common::create)]
async fn the_default_seeder_creates_the_test_user(app: Application) -> laravel::Result<()> {
    app.seed(seeders::database).await;

    let user = Account::by_email("test@example.com").await?;

    assert_eq!(user.name, "Test User");
    assert!(user.email_verified_at.is_some());

    app.assert_database_count("users", 1).await;
    app.assert_database_empty("user_roles").await;

    Ok(())
}
