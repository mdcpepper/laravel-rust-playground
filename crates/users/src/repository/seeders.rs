//! Sample user accounts for development databases.

use laravel::{
    db::{self, seeder},
    str::ulid,
};

use kernel::database::postgres_transaction;

use crate::AccountPassword;

/// Creates the verified `test@example.com` sample account with no roles.
/// Use `factory password` to sign in on a local development database.
/// Keep this account out of deployed environments because its password is public.
///
/// # Errors
///
/// Returns a hashing or storage error. An existing address makes the insert fail.
///
/// # Panics
///
/// Panics if the operating system cannot supply randomness for the ULID.
#[seeder(without_events)]
pub async fn users() -> laravel::Result<()> {
    let password = AccountPassword::from("factory password").hash().await?;

    let now = laravel::now().timestamp();

    db::transaction(async |tx| {
        let tx = postgres_transaction(tx)?;

        kernel::query_file!(
            tx,
            "database/queries/seed_user.sql",
            ulid().to_string(),
            password.0.as_str(),
            now,
        )
        .await?;

        Ok(())
    })
    .await
}
