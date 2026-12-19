//! Public response for the account directory.

use kernel::pagination::PageSchema;
use laravel::{
    http::{IntoResponse, Json, Response},
    pagination::Paginator,
};
use utoipa::{
    PartialSchema, ToSchema,
    openapi::{RefOr, Schema},
};

use crate::{UsersPage, http::resources::UserResource};

/// A JSON page of users with pagination metadata.
#[derive(Debug)]
pub struct UserListPageResponse(Json<Paginator<UserResource>>);

impl UserListPageResponse {
    /// Collects the requested page of users in ascending ID order.
    ///
    /// # Errors
    ///
    /// Returns the database error if a user row cannot be read.
    pub(crate) async fn from_page(page: UsersPage<'_>) -> laravel::Result<Self> {
        page.into_json(UserResource::from).await.map(Self)
    }
}

impl IntoResponse for UserListPageResponse {
    fn into_response(self) -> Response {
        self.0.into_response()
    }
}

/// Preserve the published component name and the reference to `UserResource`.
pub(crate) struct UserListPage;

impl PartialSchema for UserListPage {
    fn schema() -> RefOr<Schema> {
        PageSchema::<UserResource>::schema()
    }
}

impl ToSchema for UserListPage {
    fn schemas(schemas: &mut Vec<(String, RefOr<Schema>)>) {
        schemas.push((UserResource::name().into_owned(), UserResource::schema()));
        PageSchema::<UserResource>::schemas(schemas);
    }
}
