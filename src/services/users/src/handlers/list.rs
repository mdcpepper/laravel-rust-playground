use laravel::auth::Authenticated;
use laravel::pagination::Paginator;
use laravel::prelude::Json;

use crate::User;
use crate::resources::UserResource;

/// Lists users in ascending ID order, 15 per page.
///
/// # Errors
///
/// Returns a database error if counting or loading the users fails.
pub async fn index(_: Authenticated<User>) -> laravel::Result<Json<Paginator<UserResource>>> {
    let users = User::query().order_by(User::id.asc()).paginate(15).await?;

    Ok(Json(users.map(UserResource::from)))
}
