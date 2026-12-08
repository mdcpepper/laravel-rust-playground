//! Revoking a role assignment from an individual account.

use laravel::{container::Inject, db, http::NoContent};

use crate::{RevokeRole, actions::RevokeRoleAction, http::authorized::AuthorizedUser, repository::RolesRepository};

/// Handles removal of a role assignment for the host's account model.
pub(crate) struct RoleAssignments;

#[api_docs_macros::documented(operations)]
impl RoleAssignments {
    /// Revoke a role assignment.
    ///
    /// `DELETE /api/users/{user}/roles/{role}` removes a live assignment and returns
    /// an empty 204 even if the account no longer holds the role. An account with `roles.manage` may
    /// revoke its own assignment. If no account retains `roles.manage`, use `roles:bootstrap`.
    ///
    /// # Errors
    ///
    /// Returns 401 for guests, 403 without management authority, 404 for a malformed
    /// or missing target and 419 on request forgery. Database errors roll back the write.
    #[utoipa::path(
        delete, path = "/api/users/{user}/roles/{role}", tag = "Roles",
        operation_id = "revokeRole",
        params(("user" = String, Path, description = "Account ULID"), ("role" = String, Path, description = "Stable role key")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 204, description = "No content"),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
            (status = 404, description = "Target not found"),
            (status = 419, description = "Request forgery check failed"),
        )
    )]
    pub(crate) async fn destroy<U, R: RolesRepository>(
        actor: AuthorizedUser<U, RevokeRole, R>,
        action: Inject<RevokeRoleAction<R>>,
    ) -> laravel::Result<NoContent> {
        db::transaction(async |tx| action.execute(actor.permit(), tx).await).await?;

        Ok(NoContent)
    }
}
