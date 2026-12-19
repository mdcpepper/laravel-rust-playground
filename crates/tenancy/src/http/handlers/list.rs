//! Browser discovery before tenant selection.

use std::marker::PhantomData;

use laravel::{
    auth::Authenticatable,
    container::Inject,
    db,
    http::{Response, header},
    pagination,
    str::Ulid,
};

use kernel::api_errors::ApiError;
use kernel::pagination::PageSchema;
use roles::ActingUser;

use crate::{actions::DiscoverTenanciesAction, http::resources::TenancyResource, repository::TenancyRepository};

/// Tenancy routes for the host's account and injected discovery action.
#[derive(Debug)]
pub struct Tenancies<U, S>(PhantomData<(U, S)>);

#[api_docs_macros::documented(operations)]
impl<U: Authenticatable<Id = Ulid>, R: TenancyRepository> Tenancies<U, DiscoverTenanciesAction<R>> {
    /// List my tenancies.
    ///
    /// Send the browser session cookie to `GET /api/tenancies`. No tenant selection
    /// or role is required. The list is empty until the account joins an organisation.
    ///
    /// Returns `200` with `Cache-Control: no-store`. Follow `next_page_url` or
    /// use `?page=2` to continue in ascending tenant ULID order, 15 per page.
    /// Each `id` identifies one period of access. Use `tenant.id` to select
    /// the organisation even if another tenant shares its name.
    /// This example omits the pagination links and other metadata.
    ///
    /// ```json
    /// {
    ///   "data": [{
    ///     "id": "01arz3ndektsv4rrffq69g5faw",
    ///     "tenant": {"id": "01arz3ndektsv4rrffq69g5fav", "name": "Acme"}
    ///   }],
    ///   "current_page": 1, "per_page": 15, "total": 1
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials and `403` for a valid bearer
    /// token, even alongside a session cookie. Lookup failures fail the entire list.
    #[utoipa::path(
        get, path = "/api/tenancies", tag = "Tenancy",
        operation_id = "discoverTenancies",
        summary = "List my organisations",
        description = "Use your browser session without an `Authorization` header. No role or prior tenant selection \
            is required.\n\nUse `tenant.id` to identify an organisation, even if names match. \
            The outer `id` identifies your current membership and changes if you leave and rejoin.",
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = [])),
        responses(
            (status = 200, description = "Up to 15 current memberships sorted by tenant ID.",
                body = PageSchema<TenancyResource>,
                example = json!(PageSchema::example("/api/tenancies", vec![serde_json::json!({
                    "id": "01arz3ndektsv4rrffq69g5faw",
                    "tenant": {"id": "01arz3ndektsv4rrffq69g5fav", "name": "Acme"}
                })]))),
            (status = 401, description = "Missing or invalid credentials",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Remove the bearer token and use the session cookie alone.",
                body = ApiError, example = json!(ApiError::FORBIDDEN)),
        )
    )]
    pub async fn index(
        actor: ActingUser<U>,
        discover: Inject<DiscoverTenanciesAction<R>>,
    ) -> laravel::Result<Response> {
        let response = db::transaction(async |tx| {
            let page = discover.execute(&actor, pagination::current_page(), tx).await?;

            page.into_json(TenancyResource::from).await
        })
        .await?;

        Ok(Response::new(response).with_header(header::CACHE_CONTROL, "no-store"))
    }
}
