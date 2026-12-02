//! Checked PostgreSQL queries for directory pages.

use laravel::{
    db::AnyTransaction,
    stream::{TryStreamExt, try_stream},
};

use crate::{UserData, UsersPage, data::UserRows};

use super::UsersRepository;

/// Number of accounts requested per directory page.
const PER_PAGE: u64 = 15;

/// Reads directory pages from PostgreSQL.
#[derive(Debug)]
pub(super) struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn list<'tx>(&self, tx: &'tx mut AnyTransaction<'_>, page: u64) -> laravel::Result<UsersPage<'tx>> {
        let AnyTransaction::Postgres(tx) = tx else {
            return Err(laravel::Error::msg("This service requires a PostgreSQL transaction"));
        };

        let count = sqlx::query_file_scalar!("database/queries/count_users.sql")
            .fetch_one(&mut *tx.native().await?)
            .await?;

        let total = u64::try_from(count)?;
        let current_page = page.clamp(1, u64::from(u32::MAX));
        let offset = (current_page - 1) * PER_PAGE;

        let rows = if offset < total {
            let limit = i64::try_from(PER_PAGE)?;
            let offset = i64::try_from(offset)?;

            UserRows::Cursor(Box::pin(try_stream! {
                let mut connection = tx.native().await?;

                let mut rows = sqlx::query_file!("database/queries/list_users.sql", limit, offset)
                    .fetch(&mut *connection);

                while let Some(user) = rows.try_next().await? {
                    yield UserData {
                        id: user.id.parse()?,
                        name: user.name.into(),
                        email: user.email.into(),
                    };
                }
            }))
        } else {
            UserRows::Empty
        };

        Ok(UsersPage {
            rows,
            current_page,
            per_page: PER_PAGE,
            total,
        })
    }
}
