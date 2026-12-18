//! Sample user accounts for development databases.

use laravel::{
    db::{self, seeder},
    str::ulid,
};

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

    db::table("users")
        .insert(db::values! {
            id: ulid(),
            name: "Test User",
            email: "test@example.com",
            email_verified_at: now,
            password: password.0,
            created_at: now,
            updated_at: now,
        })
        .await?;

    Ok(())
}
