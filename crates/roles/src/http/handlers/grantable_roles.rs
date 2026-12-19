//! Discovery of the roles the authenticated account can assign.

use laravel::{
    auth::Authenticatable,
    db,
    pagination::{self, Paginator},
    prelude::*,
    str::Ulid,
};

use kernel::api_errors::ApiError;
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
        summary = "List roles you can assign",
        description = "Use each `key` as a choice when inviting someone or assigning a role. \
            Each role appears once. Its `grantable_roles` lists the roles the recipient could assign in turn.\n\n\
            Requires `roles.grant`. The API checks your access again when you submit the invitation or assignment.",
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "Up to 15 roles sorted by key.", body = PageSchema<RoleResource>,
                example = json!(PageSchema::example("/api/roles/grantable", vec![RoleResource::example()]))),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "The account or bearer token lacks `roles.grant`.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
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
