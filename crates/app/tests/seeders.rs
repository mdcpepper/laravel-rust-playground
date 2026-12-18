//! Feature coverage for the application seeder.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;

use accounts::Account;
use app::seeders;
use laravel::testing::prelude::*;

/// The default seeder creates one verified sample account and assigns no roles.
#[laravel::test]
async fn the_default_seeder_creates_the_test_user(app: Application) -> laravel::Result<()> {
    app.seed(seeders::database).await;

    let user = Account::by_email("test@example.com").await?;

    assert_eq!(user.name, "Test User");
    assert!(user.email_verified_at.is_some());
    app.assert_database_count("users", 1).await;
    app.assert_database_empty("user_roles").await;

    Ok(())
}
