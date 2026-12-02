use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::pagination::{self, Paginator};
use laravel::prelude::Json;

use crate::User;
use crate::repository::UsersRepository;
use crate::resources::UserResource;

/// Lists users in ascending ID order, 15 per page.
///
/// # Errors
///
/// Returns a database error if counting or loading the users fails.
pub async fn index<R: UsersRepository>(
    _: Authenticated<User>,
    repository: Inject<R>,
) -> laravel::Result<Json<Paginator<UserResource>>> {
    let users = repository.list(pagination::current_page()).await?;

    Ok(Json(users.map(UserResource::from)))
}

#[cfg(test)]
mod tests;
