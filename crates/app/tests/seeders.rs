//! Feature coverage for the application seeder.

use app::seeders;
use laravel::testing::prelude::*;
use users::User;

/// Looks up the default account by email after running the application seeder.
#[laravel::test]
async fn the_default_seeder_creates_the_test_user(app: Application) -> laravel::Result<()> {
    app.seed(seeders::database).await;

    let user = User::query()
        .filter(User::email.eq("test@example.com"))
        .first_or_fail()
        .await?;

    assert_eq!(user.name, "Test User");

    Ok(())
}
