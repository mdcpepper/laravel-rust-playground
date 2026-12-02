//! Serialization of directory entries and their pagination metadata.

use laravel::{
    http::{IntoResponse, Json, Response},
    pagination::Paginator,
    stream::{StreamExt, TryStreamExt},
};

use crate::{UsersPage, http::resources::UserResource};

/// A JSON page of user resources with directory pagination metadata.
#[derive(Debug)]
pub struct UserListPageResponse(Paginator<UserResource>);

impl UserListPageResponse {
    /// Collects the users on the requested page in directory order.
    ///
    /// # Errors
    ///
    /// Returns the database error if a user row cannot be read.
    pub async fn from_page(mut page: UsersPage<'_>) -> laravel::Result<Self> {
        Ok(Self(Paginator::new(
            page.by_ref().map_ok(UserResource::from).try_collect().await?,
            page.total(),
            page.per_page(),
            page.current_page(),
        )))
    }
}

impl IntoResponse for UserListPageResponse {
    fn into_response(self) -> Response {
        Json(self.0).into_response()
    }
}
