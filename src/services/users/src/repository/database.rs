use laravel::pagination::Paginator;

use super::UsersRepository;
use crate::User;

/// Reads the user directory from the application's database.
#[derive(Debug)]
pub struct DatabaseUsersRepository;

impl UsersRepository for DatabaseUsersRepository {
    async fn list(&self, page: u64) -> laravel::Result<Paginator<User>> {
        User::query().order_by(User::id.asc()).paginate(15).page(page).await
    }
}
