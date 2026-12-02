use super::UsersRepository;
use crate::{User, UserData, UsersPage};

/// Reads the user directory from the application's database.
#[derive(Debug)]
pub(super) struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn list(&self, page: u64) -> laravel::Result<UsersPage> {
        let users = User::query().order_by(User::id.asc()).paginate(15).page(page).await?;
        Ok(UsersPage {
            paginator: users.map(UserData::from),
        })
    }
}
