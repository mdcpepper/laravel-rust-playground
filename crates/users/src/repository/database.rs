//! Checked PostgreSQL queries for directory pages.

use laravel::{
    db::AnyTransaction,
    stream::{StreamExt, TryStreamExt, empty, try_stream},
};
use roles::Permit;

use super::UsersRepository;
use crate::{ListUsers, UserData, UsersPage};

/// Number of accounts requested per directory page.
const PER_PAGE: u64 = 15;

/// Reads the user directory from PostgreSQL.
#[derive(Debug)]
pub(super) struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn list<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        let AnyTransaction::Postgres(tx) = tx else {
            return Err(laravel::Error::msg("This service requires a PostgreSQL transaction"));
        };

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
                        id: user.id.parse()?,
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
