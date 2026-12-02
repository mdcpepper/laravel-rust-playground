//! Database queries for the paginated user directory.

use crate::{User, UsersPage, data::UserRows};

use super::UsersRepository;

/// Number of accounts requested per directory page.
const PER_PAGE: u64 = 15;

/// Reads the user directory from the application's database.
#[derive(Debug)]
pub(super) struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn list(&self, page: u64) -> laravel::Result<UsersPage> {
        let query = User::query();

        let total = query.count().await?;

        let current_page = page.clamp(1, u64::from(u32::MAX));

        let offset = (current_page - 1) * PER_PAGE;

        let rows = if offset < total {
            UserRows::Cursor(query.order_by(User::id.asc()).offset(offset).limit(PER_PAGE).cursor())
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
