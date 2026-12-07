//! PostgreSQL storage for user accounts.

use kernel::{database::postgres_transaction, parse_ulid};
use laravel::{
    db::{self, AnyTransaction},
    stream::{StreamExt, TryStreamExt, empty, try_stream},
    time::Timestamp,
    validation::InvalidInput,
};
use sqlx::types::time::{OffsetDateTime, PrimitiveDateTime};

use roles::ReadPermit;

use crate::{ListUsers, NewAccount, UserData, UsersPage};

use super::{UsersRepository, reservations::ReleasableReservation};

/// Number of users requested per page.
const PER_PAGE: u64 = 15;

/// Stores user accounts in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn create(&self, tx: &mut AnyTransaction<'_>, account: NewAccount) -> laravel::Result<UserData> {
        let id = laravel::str::ulid();

        if let Some(expired) = ReleasableReservation::expired(tx, &account.email).await? {
            expired.release().await?;
        }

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

    async fn list<'tx>(&self, read: ReadPermit<'tx, '_, '_, ListUsers>) -> laravel::Result<UsersPage<'tx>> {
        let (tx, target) = read.into_parts()?;
        let current_page = target.page;
        let tx = postgres_transaction(tx)?;

        let count = sqlx::query_file_scalar!("database/queries/count_users.sql")
            .fetch_one(&mut *tx.native().await?)
            .await?;

        let total = u64::try_from(count)?;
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

/// Encodes UTC at the connection's configured precision, matching Laravel's timestamp bindings.
///
/// # Errors
///
/// Returns an error if the connection or timestamp cannot be represented.
pub(crate) fn timestamp(value: Timestamp) -> laravel::Result<PrimitiveDateTime> {
    let precision = db::default_connection()?.configuration().time_precision.min(6);
    let step = 10_i128.pow(u32::from(9 - precision));
    let nanos = value.as_nanosecond();

    let utc = OffsetDateTime::from_unix_timestamp_nanos(nanos - nanos.rem_euclid(step))?;

    Ok(PrimitiveDateTime::new(utc.date(), utc.time()))
}

#[cfg(test)]
mod tests {
    use laravel::{testing::prelude::*, time::Timestamp};

    use crate::testing::users_app;

    /// Account timestamps round down to PostgreSQL microseconds on either side of the epoch.
    #[laravel::test(app = users_app)]
    fn account_timestamp_preserves_stored_precision(_app: Application) -> laravel::Result<()> {
        for (nanos, stored) in [(123_456_789, 123_456_000), (-123_456_789, -123_457_000)] {
            let encoded = super::timestamp(Timestamp::from_nanosecond(nanos)?)?;

            assert_eq!(encoded.assume_utc().unix_timestamp_nanos(), stored);
        }

        Ok(())
    }
}
