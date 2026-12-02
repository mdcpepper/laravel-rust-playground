//! Sample user accounts for development databases.

use laravel::db::seeder;
use laravel::model::create;

use crate::User;

/// Creates the default test user.
///
/// # Errors
///
/// Returns a database error if the user cannot be inserted.
#[seeder(without_events)]
pub async fn users() -> laravel::Result<()> {
    create!(User::factory() {
        name: "Test User",
        email: "test@example.com",
    })
    .await?;

    Ok(())
}
