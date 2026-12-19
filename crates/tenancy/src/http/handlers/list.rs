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
    ///     "id": "01ARZ3NDEKTSV4RRFFQ69G5FAW",
    ///     "tenant": {"id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "name": "Acme"}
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
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = [])),
        responses(
            (status = 200, description = "Current tenancies", body = PageSchema<TenancyResource>),
            (status = 401, description = "Missing or invalid credentials"),
            (status = 403, description = "Browser session required"),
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
