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

/// JSON representation of the framework paginator returned by this endpoint.
#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "Laravel serializes the paginator; this type describes its wire format"
)]
pub(crate) struct UserListPage {
    /// Requested page number.
    current_page: u64,
    /// Accounts on this page.
    data: Vec<UserResource>,
    /// URL of the first page.
    first_page_url: String,
    /// One-based position of the first result, or null for an empty page.
    #[schema(required)]
    from: Option<u64>,
    /// Number of the last page.
    last_page: u64,
    /// URL of the last page.
    last_page_url: String,
    /// Navigation entries for the current page window.
    links: Vec<PageLink>,
    /// URL of the next page, if any.
    #[schema(required)]
    next_page_url: Option<String>,
    /// Base URL of the listing.
    path: String,
    /// Maximum number of accounts per page.
    per_page: u64,
    /// URL of the previous page, if any.
    #[schema(required)]
    prev_page_url: Option<String>,
    /// One-based position of the final result on the page.
    #[schema(required)]
    to: Option<u64>,
    /// Number of matching accounts across all pages.
    total: u64,
}

/// One entry in the framework paginator’s navigation links.
#[derive(utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "Laravel serializes the paginator; this type describes its wire format"
)]
struct PageLink {
    /// Destination, or null for a disabled link.
    #[schema(required)]
    url: Option<String>,
    /// Display text.
    label: String,
    /// Target page number. Omitted for gaps.
    page: Option<u64>,
    /// Whether this entry marks the current page.
    active: bool,
}
