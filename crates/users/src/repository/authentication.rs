//! Active account lookups and credential persistence for the session guard.

use laravel::{auth::RememberToken, db, hash::PasswordHash};

pub(super) mod session;
mod user;

use kernel::{UserId, database::postgres_transaction};

use super::database::timestamp;

pub use session::configure_session_auth;
pub(crate) use session::register_session_provider;
pub use user::{TokenOwner, User};

/// Loads the same eligible account for session and bearer authentication.
/// The caller supplies the ID from the session or the matched token row.
/// This lookup checks eligibility and leaves credential verification to the caller.
///
/// # Errors
///
/// Returns a storage or account decoding error.
pub(super) async fn find_active_user_in(tx: &mut db::Transaction<'_>, id: UserId) -> laravel::Result<Option<User>> {
    kernel::query_file!(
        postgres_transaction(tx)?,
        "database/queries/find_session_user.sql",
        id.to_string();
        select_one_as AuthUserRow {
            id, password, remember_token,
        }
    )
    .await?
    .map_or(Ok(None), User::from_row)
}

/// Loads the active account with the supplied login email.
///
/// # Errors
///
/// Returns a storage or account decoding error.
async fn find_login_user(email: &str) -> laravel::Result<Option<User>> {
    // PostgreSQL text cannot contain NUL, so no stored address can match.
    if email.contains('\0') {
        return Ok(None);
    }

    db::transaction(async |tx| {
        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/find_login_user.sql",
            email;
            select_one_as AuthUserRow {
                id, password, remember_token,
            }
        )
        .await?
        .map_or(Ok(None), User::from_row)
    })
    .await
}

/// Replaces the stored password hash and records when it changed.
///
/// # Errors
///
/// Returns a storage error or an error encoding the timestamp.
async fn update_password(user: &User, password: &PasswordHash) -> laravel::Result<()> {
    let updated_at = timestamp(laravel::now().timestamp())?;

    db::transaction(async |tx| {
        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/update_user_password.sql",
            user.id().to_string(),
            password.as_str(),
            updated_at
        )
        .await?;

        Ok(())
    })
    .await
}

/// Stores a replacement remember token without changing the account's update time.
///
/// # Errors
///
/// Returns a storage error if the update fails.
async fn update_remember_token(user: &User, token: &str) -> laravel::Result<()> {
    db::transaction(async |tx| {
        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/update_user_remember_token.sql",
            user.id().to_string(),
            token
        )
        .await?;

        Ok(())
    })
    .await
}

/// PostgreSQL fields required to hydrate an authenticated account.
#[derive(db::FromRow)]
struct AuthUserRow {
    /// The stored account ID.
    id: Option<String>,

    /// The stored credential hash.
    password: Option<PasswordHash>,

    /// The token for persistent sign-in.
    remember_token: Option<RememberToken>,
}

/// Loads the guard identity for a new fixture on the test's current connection.
/// This also works before the caller commits the account.
///
/// # Errors
///
/// Returns a fixture creation error or a failure to load its active identity.
///
/// # Panics
///
/// Panics if the operating system cannot supply randomness for the fixture ULID.
#[cfg(test)]
pub(crate) async fn verified_user() -> laravel::Result<User> {
    let account = test_accounts::Account::verified().create().await?;

    find_login_user(&account.email)
        .await?
        .ok_or_else(|| laravel::Error::msg("expected an active account"))
}
