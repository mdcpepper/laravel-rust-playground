//! Discovery of the roles the authenticated account can assign.

use laravel::{
    auth::Authenticatable,
    db,
    pagination::{self, Paginator},
    prelude::*,
    str::Ulid,
};

use kernel::pagination::PageSchema;

use crate::{
    actions::{ListGrantableRoles, ListGrantableRolesAction},
    http::resources::RoleResource,
    permit::Actor,
    repository::{RoleCatalogRepository, RolesRepository},
};

/// Role choices for an invitation or a direct grant to another account.
pub(crate) struct GrantableRoles;

#[api_docs_macros::documented(operations)]
impl GrantableRoles {
    /// List roles the caller may grant.
    ///
    /// `GET /api/roles/grantable` returns up to 15 choices in `data`, ordered by key.
    /// Follow `next_page_url` or request `?page=2` to continue. Each direct target
    /// counts once toward `total`, even when multiple assignments allow the grant.
    /// The account must hold `roles.grant`. A bearer token must also include that scope.
    ///
    /// Each choice includes its key, name, permissions and the direct target keys
    /// its recipient could grant through that role. A role without `roles.grant`
    /// has an empty `grantable_roles` array. Writes check eligibility again.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials and `403` for a missing grant or scope.
    /// A storage or decoding error fails the entire response.
    #[utoipa::path(
        get, path = "/api/roles/grantable", tag = "Roles",
        operation_id = "listGrantableRoles",
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "OK", body = PageSchema<RoleResource>),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
        )
    )]
    pub(crate) async fn index<U: Authenticatable<Id = Ulid>, R: RolesRepository, C: RoleCatalogRepository>(
        actor: Actor<U, R>,
        action: Inject<ListGrantableRolesAction<C>>,
    ) -> laravel::Result<Json<Paginator<RoleResource>>> {
        let permit = actor.permit::<ListGrantableRoles>(pagination::current_page()).await?;

        db::transaction(async |tx| {
            let page = action.execute(&permit, tx).await?;

            page.into_json(RoleResource::from).await
        })
        .await
    }
}
