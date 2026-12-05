//! Sample user accounts for development databases.

use laravel::db::seeder;
use laravel::model::create;

use crate::User;

/// Creates a verified `test@example.com` account with the
/// [factory password](crate::UserFactory::PASSWORD) and no roles.
///
/// # Errors
///
/// Returns a hashing or storage error. An existing address makes the insert fail.
#[seeder(without_events)]
pub async fn users() -> laravel::Result<()> {
    create!(User::factory() {
        name: "Test User",
        email: "test@example.com",
    })
    .await?;

    Ok(())
}
