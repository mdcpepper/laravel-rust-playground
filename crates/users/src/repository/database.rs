//! PostgreSQL storage for user accounts.

use kernel::{database::postgres_transaction, parse_ulid};
use laravel::{
    db::{self, AnyTransaction},
    str::Ulid,
    stream::{StreamExt, TryStreamExt, empty, try_stream},
    time::Timestamp,
    validation::InvalidInput,
};
use sqlx::types::time::{OffsetDateTime, PrimitiveDateTime};

use roles::Permit;

use crate::{ListUsers, NewAccount, UserData, UserEmail, UsersPage};

use super::UsersRepository;

/// Number of users requested per page.
const PER_PAGE: u64 = 15;

/// Stores user accounts in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn create(&self, tx: &mut AnyTransaction<'_>, id: Ulid, account: NewAccount) -> laravel::Result<UserData> {
        release_expired_reservation(tx, &account.email).await?;

        let tx = postgres_transaction(tx)?;

        let now = OffsetDateTime::from_unix_timestamp_nanos(laravel::now().timestamp().as_nanosecond())?;
        let timestamp = PrimitiveDateTime::new(now.date(), now.time());

        let result = sqlx::query_file!(
            "database/queries/create_user.sql",
            id.to_string(),
            account.name.as_str(),
            account.email.as_str().trim(),
            account.password.as_str(),
            timestamp,
        )
        .fetch_one(&mut *tx.native().await?)
        .await;

        match result {
            Ok(user) => Ok(UserData {
                id: parse_ulid(&user.id).map_err(laravel::Error::msg)?,
                name: user.name.into(),
                email: user.email.into(),
            }),
            Err(sqlx::Error::Database(error))
                if error.is_unique_violation()
                    && matches!(
                        error.constraint(),
                        Some("users_email_unique" | "users_normalized_email_unique")
                    ) =>
            {
                Err(InvalidInput::new()
                    .with("email", "This email address is already in use.")
                    .into())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn list<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        let tx = postgres_transaction(tx)?;

        let count = sqlx::query_file_scalar!("database/queries/count_users.sql")
            .fetch_one(&mut *tx.native().await?)
            .await?;

        let total = u64::try_from(count)?;
        let current_page = permit.query.page();
        let offset = (current_page - 1) * PER_PAGE;

        let rows = if offset < total {
            let limit = i64::try_from(PER_PAGE)?;
            let offset = i64::try_from(offset)?;

            try_stream! {
                let mut connection = tx.native().await?;

                let mut rows = sqlx::query_file!("database/queries/list_users.sql", limit, offset)
                    .fetch(&mut *connection);

                while let Some(user) = rows.try_next().await? {
                    yield UserData {
                        id: parse_ulid(&user.id).map_err(laravel::Error::msg)?,
                        name: user.name.into(),
                        email: user.email.into(),
                    };
                }
            }
            .boxed()
        } else {
            empty().boxed()
        };

        Ok(UsersPage {
            rows,
            current_page,
            per_page: PER_PAGE,
            total,
        })
    }
}

/// Locks a matching pending account and its invitation before reading the clock.
/// Deleting the account cascades to its invitation, delivery lease and role assignments.
/// The caller keeps the locks until the replacement commits or rolls back.
///
/// # Errors
///
/// Returns an error if the reservation cannot be locked or released.
async fn release_expired_reservation(tx: &mut AnyTransaction<'_>, email: &UserEmail) -> laravel::Result<()> {
    let mut connection = postgres_transaction(tx)?.native().await?;

    let reservation = sqlx::query_file!("database/queries/lock_pending_reservation.sql", email.as_str())
        .fetch_optional(&mut *connection)
        .await?;

    if let Some(reservation) = reservation
        && reservation.expires_at <= timestamp(laravel::now().timestamp())?
    {
        release_pending_reservation(&mut connection, &reservation.id).await?;
    }

    Ok(())
}

/// Deletes a locked pending account and cascades to its invitation, queued mail and grants.
/// The caller checks the reason for release while holding both row locks.
///
/// # Errors
///
/// Returns a storage error or 404 if the matching account could not be removed.
pub(super) async fn release_pending_reservation(connection: &mut sqlx::PgConnection, id: &str) -> laravel::Result<()> {
    let released = sqlx::query_file!("database/queries/release_pending_reservation.sql", id)
        .execute(connection)
        .await?;

    if released.rows_affected() == 0 {
        return Err(laravel::abort(404));
    }

    Ok(())
}

/// Encodes UTC at the connection's configured precision, matching Laravel's timestamp bindings.
///
/// # Errors
///
/// Returns an error if the connection or timestamp cannot be represented.
pub(super) fn timestamp(value: Timestamp) -> laravel::Result<PrimitiveDateTime> {
    let precision = db::default_connection()?.configuration().time_precision.min(6);
    let step = 10_i128.pow(u32::from(9 - precision));
    let nanos = value.as_nanosecond();

    let utc = OffsetDateTime::from_unix_timestamp_nanos(nanos - nanos.rem_euclid(step))?;

    Ok(PrimitiveDateTime::new(utc.date(), utc.time()))
}
