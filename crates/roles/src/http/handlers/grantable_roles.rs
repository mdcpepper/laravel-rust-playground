//! Discovery of the roles the authenticated account can assign.

use laravel::{db, prelude::*};

use crate::{
    actions::{ListGrantableRoles, ListGrantableRolesAction},
    http::{authorized::AuthorizedUser, resources::RoleResource},
    repository::RolesRepository,
};

/// Role choices for an invitation or a direct grant to another account.
pub(crate) struct GrantableRoles;

#[api_docs_macros::documented(operations)]
impl GrantableRoles {
    /// List roles the caller may grant.
    ///
    /// `GET /api/roles/grantable` returns a key-sorted array of current choices.
    ///
    /// Each choice includes its key, name, permissions and the direct target keys
    /// its recipient could grant through that role. A role without `roles.grant`
    /// has an empty `grantable_roles` array. Writes check eligibility again.
    ///
    /// # Errors
    ///
    /// Returns `401` for guests or `403` without `roles.grant`. Storage errors propagate.
    #[utoipa::path(
        get, path = "/api/roles/grantable", tag = "Roles",
        operation_id = "listGrantableRoles",
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "OK", body = Vec<RoleResource>),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
        )
    )]
    pub(crate) async fn index<U, R: RolesRepository>(
        actor: AuthorizedUser<U, ListGrantableRoles, R>,
        action: Inject<ListGrantableRolesAction<R>>,
    ) -> laravel::Result<Json<Vec<RoleResource>>> {
        let choices = db::transaction(async |tx| action.execute(actor.permit(), tx).await).await?;

        Ok(Json(choices.into_iter().map(RoleResource::from).collect()))
    }
}
