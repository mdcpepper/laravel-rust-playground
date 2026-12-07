//! Storage for session identities and credentials.

use kernel::{database::postgres_transaction, parse_ulid};
use laravel::{auth::RememberToken, db, hash::PasswordHash, str::Ulid, time::Timestamp};
use sqlx::types::time::PrimitiveDateTime;

use crate::User;

use super::database::timestamp;

/// Loads a session identity if the account is eligible to sign in.
///
/// # Errors
///
/// Returns a storage or account decoding error.
pub(crate) async fn find_session_user(id: Ulid) -> laravel::Result<Option<User>> {
    db::transaction(async |tx| find_active_user_in(tx, id).await).await
}

/// Loads the same eligible account for session and bearer authentication.
///
/// # Errors
///
/// Returns a storage or account decoding error.
pub(super) async fn find_active_user_in(tx: &mut db::AnyTransaction<'_>, id: Ulid) -> laravel::Result<Option<User>> {
    let tx = postgres_transaction(tx)?;

    sqlx::query_file_as!(AuthUserRow, "database/queries/find_session_user.sql", id.to_string())
        .fetch_optional(&mut *tx.native().await?)
        .await?
        .map(User::try_from)
        .transpose()
}

/// Loads the active account with the supplied login email.
///
/// # Errors
///
/// Returns a storage or account decoding error.
pub(crate) async fn find_login_user(email: &str) -> laravel::Result<Option<User>> {
    // PostgreSQL text cannot contain NUL, so no stored address can match.
    if email.contains('\0') {
        return Ok(None);
    }

    db::transaction(async |tx| {
        let tx = postgres_transaction(tx)?;

        sqlx::query_file_as!(AuthUserRow, "database/queries/find_login_user.sql", email)
            .fetch_optional(&mut *tx.native().await?)
            .await?
            .map(User::try_from)
            .transpose()
    })
    .await
}

/// Replaces the stored password hash and records when it changed.
///
/// # Errors
///
/// Returns a storage error or an error encoding the timestamp.
pub(crate) async fn update_password(id: Ulid, password: &PasswordHash) -> laravel::Result<()> {
    let updated_at = timestamp(laravel::now().timestamp())?;

    db::transaction(async |tx| {
        let tx = postgres_transaction(tx)?;

        sqlx::query_file!(
            "database/queries/update_user_password.sql",
            id.to_string(),
            password.as_str(),
            updated_at,
        )
        .execute(&mut *tx.native().await?)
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
pub(crate) async fn update_remember_token(id: Ulid, token: &str) -> laravel::Result<()> {
    db::transaction(async |tx| {
        let tx = postgres_transaction(tx)?;

        sqlx::query_file!("database/queries/update_user_remember_token.sql", id.to_string(), token)
            .execute(&mut *tx.native().await?)
            .await?;

        Ok(())
    })
    .await
}

/// PostgreSQL fields required to hydrate an authenticated account.
struct AuthUserRow {
    /// The stored account ID.
    id: String,

    /// The account's display name.
    name: String,

    /// The address used for sign-in.
    email: String,

    /// When the account verified its address.
    email_verified_at: Option<PrimitiveDateTime>,

    /// When the account accepted its invitation.
    invitation_accepted_at: Option<PrimitiveDateTime>,

    /// The stored credential hash.
    password: PasswordHash,

    /// The token for persistent sign-in.
    remember_token: Option<RememberToken>,

    /// When the account was created.
    created_at: PrimitiveDateTime,

    /// When the account was last updated.
    updated_at: PrimitiveDateTime,
}

impl TryFrom<AuthUserRow> for User {
    type Error = laravel::Error;

    fn try_from(row: AuthUserRow) -> laravel::Result<Self> {
        Ok(Self {
            id: parse_ulid(&row.id).map_err(laravel::Error::msg)?,
            name: row.name,
            email: row.email,
            email_verified_at: row.email_verified_at.map(decode_timestamp).transpose()?,
            invitation_accepted_at: row.invitation_accepted_at.map(decode_timestamp).transpose()?,
            password: row.password,
            remember_token: row.remember_token,
            created_at: decode_timestamp(row.created_at)?,
            updated_at: decode_timestamp(row.updated_at)?,
            __connection: laravel::model::__Connection::default(),
        })
    }
}

/// Reads a PostgreSQL account timestamp as a UTC instant.
///
/// # Errors
///
/// Returns an error when the value is outside the application's timestamp range.
fn decode_timestamp(value: PrimitiveDateTime) -> laravel::Result<Timestamp> {
    Ok(Timestamp::from_nanosecond(value.assume_utc().unix_timestamp_nanos())?)
}
