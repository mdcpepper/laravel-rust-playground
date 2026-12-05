//! Default seed data for the application database.

use laravel::db::seeder;

/// Runs the users package's sample account seeder. It grants no roles.
///
/// # Errors
///
/// Propagates errors from creating the sample account.
#[seeder(default, without_events)]
pub async fn database() -> laravel::Result<()> {
    users::seeders::users().await
}
