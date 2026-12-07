//! Revoking a role assignment from an individual account.

use std::marker::PhantomData;

use laravel::{auth::Authenticatable, container::Inject, db, http::NoContent, str::Ulid};

use crate::{RevokeRole, actions::RevokeRoleAction, http::authorized::AuthorizedUser, repository::RolesRepository};

/// Handles removal of a role assignment for the host's account model.
pub(crate) struct RoleAssignments<U, R>(PhantomData<(U, R)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> RoleAssignments<U, R> {
    /// `DELETE /api/users/{user}/roles/{role}` removes a live assignment and returns
    /// an empty 204 even if the account no longer holds the role. An account with `roles.manage` may
    /// revoke its own assignment. If no account retains `roles.manage`, use `roles:bootstrap`.
    ///
    /// # Errors
    ///
    /// Returns 401 for guests, 403 without management authority, 404 for a malformed
    /// or missing target and 419 on request forgery. Database errors roll back the write.
    pub(crate) async fn destroy(
        actor: AuthorizedUser<U, RevokeRole, R>,
        action: Inject<RevokeRoleAction<R>>,
    ) -> laravel::Result<NoContent> {
        db::transaction(async |tx| action.execute(actor.permit(), tx).await).await?;

        Ok(NoContent)
    }
}
