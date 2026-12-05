//! Serialization of listed users and their pagination metadata.

use laravel::{
    http::{IntoResponse, Json, Response},
    pagination::Paginator,
    stream::{StreamExt, TryStreamExt},
};

use crate::{UsersPage, http::resources::UserResource};

/// A JSON page of users with pagination metadata.
#[derive(Debug)]
pub struct UserListPageResponse(Paginator<UserResource>);

impl UserListPageResponse {
    /// Collects the requested page of users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns the database error if a user row cannot be read.
    pub(crate) async fn from_page(mut page: UsersPage<'_>) -> laravel::Result<Self> {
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
