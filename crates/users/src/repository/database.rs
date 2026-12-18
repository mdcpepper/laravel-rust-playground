//! PostgreSQL storage for user accounts.

use kernel::{database::postgres_transaction, parse_ulid};
use laravel::{
    db::{self, Transaction},
    stream::{StreamExt, TryStreamExt, empty, try_stream},
    time::{SignedDuration, Timestamp},
    validation::InvalidInput,
};

use roles::ReadPermit;

use crate::{ListUsers, NewAccount, UserData, UsersPage};

use super::{UsersRepository, reservations::ReleasableReservation};

/// Number of users requested per page.
const PER_PAGE: u64 = 15;

/// PostgreSQL timestamps count microseconds from 2000-01-01 00:00:00 UTC.
const POSTGRES_EPOCH: Timestamp = Timestamp::constant(946_684_800, 0);

/// Stores user accounts in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn create(&self, tx: &mut Transaction<'_>, account: NewAccount) -> laravel::Result<UserData> {
        let tx = postgres_transaction(tx)?;
        let id = laravel::str::ulid();

        if let Some(expired) = ReleasableReservation::expired(tx, &account.email).await? {
            expired.release().await?;
        }

        // SQLx sent whole microseconds since PostgreSQL's epoch. Bind them as UTC text
        // so only the column rounds the value to its declared precision.
        let micros = laravel::now().timestamp().duration_since(POSTGRES_EPOCH).as_micros();
        let created_at = POSTGRES_EPOCH
            .checked_add(SignedDuration::from_micros_i128(micros))?
            .to_string();
        let result = kernel::query_file!(
            tx,
            "database/queries/create_user.sql",
            id.to_string(),
            account.name.as_str(),
            account.email.as_str().trim(),
            account.password.as_str(),
            created_at;
            insert_returning_as {
                id: String = "id!",
                name: String,
                email: String,
            }
        )
        .await;

        match result {
            Ok(Some(row)) => user_data(&row.id, row.name, row.email),
            Ok(None) => Err(laravel::Error::msg("User insert returned no account")),
            Err(error)
                if db::is_unique_violation(&error)
                    && matches!(
                        kernel::database::constraint(&error),
                        Some("users_email_unique" | "users_normalized_email_unique")
                    ) =>
            {
                Err(InvalidInput::new()
                    .with("email", "This email address is already in use.")
                    .into())
            }
            Err(error) => Err(error),
        }
    }

    async fn list<'tx>(&self, read: ReadPermit<'tx, '_, '_, ListUsers>) -> laravel::Result<UsersPage<'tx>> {
        let (tx, target) = read.into_parts()?;
        let tx = postgres_transaction(tx)?;
        let current_page = target.page;
        let count = kernel::query_file!(tx, "database/queries/count_users.sql"; scalar<i64>)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected a row from count_users"))?;

        let total = u64::try_from(count)?;
        let offset = (current_page - 1) * PER_PAGE;

        let rows = if offset < total {
            let limit = i64::try_from(PER_PAGE)?;
            let offset = i64::try_from(offset)?;

            let mut rows = kernel::query_file!(
                tx,
                "database/queries/list_users.sql",
                limit,
                offset;
                cursor_as {
                    id: String = "id!",
                    name: String = "name!",
                    email: String = "email!",
                }
            );
            try_stream! {
                while let Some(row) = rows.try_next().await? {
                    yield user_data(&row.id, row.name, row.email)?;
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

/// Reads public account fields and checks the stored identifier.
///
/// # Errors
///
/// Returns an error for a missing or invalid account field.
fn user_data(id: &str, name: String, email: String) -> laravel::Result<UserData> {
    Ok(UserData {
        id: parse_ulid(id).map_err(laravel::Error::msg)?,
        name: name.into(),
        email: email.into(),
    })
}

/// Encodes UTC at the connection's configured precision, matching Laravel's timestamp bindings.
///
/// # Errors
///
/// Returns an error if the connection or timestamp cannot be represented.
pub(crate) fn timestamp(value: Timestamp) -> laravel::Result<Timestamp> {
    let precision = db::default_connection()?.configuration().time_precision.min(6);
    let step = 10_i128.pow(u32::from(9 - precision));
    let nanos = value.as_nanosecond();

    Ok(Timestamp::from_nanosecond(nanos - nanos.rem_euclid(step))?)
}

#[cfg(test)]
mod tests {
    use laravel::{db, testing::prelude::*, time::Timestamp};

    use crate::{
        CreateAccountAction, NewAccount,
        testing::{millisecond_users_app, users_app},
    };

    /// PostgreSQL rounds both account timestamps after receiving whole microseconds.
    #[laravel::test(app = millisecond_users_app)]
    async fn account_insert_preserves_column_rounding(app: Application) -> laravel::Result<()> {
        let create = app.resolve::<CreateAccountAction>().await;
        for (index, (instant, expected)) in [
            ("2026-01-01T00:00:00.123900789Z", "2026-01-01T00:00:00.124Z"),
            ("2026-01-01T00:00:00.123499999Z", "2026-01-01T00:00:00.123Z"),
            ("1999-12-31T23:59:59.876500499Z", "1999-12-31T23:59:59.877Z"),
        ]
        .into_iter()
        .enumerate()
        {
            app.travel_to(instant.parse::<Timestamp>()?);
            let account = NewAccount {
                name: "Reader".into(),
                email: format!("reader{index}@example.test").into(),
                password: "unusable".into(),
            };
            let user = db::transaction(async |tx| create.execute(tx, account).await).await?;
            let stored = db::table("users").filter(db::col("id").eq(user.id));
            let expected = expected.parse::<Timestamp>()?;
            assert_eq!(stored.clone().value::<Timestamp>("created_at").await?, Some(expected));
            assert_eq!(stored.value::<Timestamp>("updated_at").await?, Some(expected));
        }
        Ok(())
    }

    /// Account timestamps round down to PostgreSQL microseconds on either side of the epoch.
    #[laravel::test(app = users_app)]
    fn account_timestamp_preserves_stored_precision(_app: Application) -> laravel::Result<()> {
        for (nanos, stored) in [(123_456_789, 123_456_000), (-123_456_789, -123_457_000)] {
            let encoded = super::timestamp(Timestamp::from_nanosecond(nanos)?)?;

            assert_eq!(encoded.as_nanosecond(), stored);
        }

        Ok(())
    }
}
