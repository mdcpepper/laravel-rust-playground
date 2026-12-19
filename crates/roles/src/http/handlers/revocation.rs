//! Revoking a role assignment from an individual account.

use laravel::{container::Inject, db, http::NoContent};

use kernel::api_errors::ApiError;

use crate::{RevokeRole, actions::RevokeRoleAction, permit::AuthorizedUser, repository::RolesRepository};

/// Handles removal of a role assignment using the host's guard identity.
pub(crate) struct RoleAssignments;

#[api_docs_macros::documented(operations)]
impl RoleAssignments {
    /// Revoke a role assignment.
    ///
    /// `DELETE /api/users/{user}/roles/{role}` removes a live assignment and returns
    /// an empty 204 even if the account no longer holds the role. An account with `roles.manage` may
    /// revoke its own assignment. A bearer token must include `roles.manage`.
    /// If no account retains `roles.manage`, use `roles:bootstrap`.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials, `403` for a missing grant,
    /// missing scope or failed session CSRF check, and `404` for a malformed or
    /// missing target. Database errors roll back the write.
    #[utoipa::path(
        delete, path = "/api/users/{user}/roles/{role}", tag = "Roles",
        operation_id = "revokeRole",
        summary = "Remove a role from a user",
        description = "Remove one assignment while keeping the role available to other users. \
            You can remove your own assignment, which may end your access to role management.\n\n\
            Requires `roles.manage`.",
        params(
            ("user" = String, Path, description = "Account ULID"),
            ("role" = String, Path, description = "Stable role key")
        ),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 204, description = "The assignment was removed or was already absent."),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Missing `roles.manage` or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 404, description = "The account ID or role key is invalid or unknown.",
                body = ApiError, example = json!(ApiError::NOT_FOUND)),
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
