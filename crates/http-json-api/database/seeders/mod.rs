//! Default seed data for the application database.

use laravel::db::seeder;

/// Seeds the default test account through the users service.
///
/// # Errors
///
/// Returns a database error if the account cannot be created.
#[seeder(default, without_events)]
pub async fn database() -> laravel::Result<()> {
    users::seeders::users().await
}
