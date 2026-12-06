//! Discovery of the roles the authenticated account can assign.

use std::marker::PhantomData;

use laravel::{auth::Authenticatable, prelude::*, str::Ulid};

use crate::{http::resources::RoleResource, repository::RolesRepository, service::Service};

/// Role choices for an invitation or a direct grant to another account.
pub(crate) struct GrantableRoles<U, S>(PhantomData<(U, S)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> GrantableRoles<U, Service<R>> {
    /// `GET /api/roles/grantable` returns a key-sorted array of current choices.
    ///
    /// Each choice includes its key, name, permissions and the direct target keys
    /// its recipient could grant through that role. A role without `roles.grant`
    /// has an empty `grantable_roles` array. Writes check eligibility again.
    ///
    /// # Errors
    ///
    /// Returns `401` for guests or `403` without `roles.grant`. Storage errors propagate.
    pub(crate) async fn index(
        actor: Authenticated<U>,
        service: Inject<Service<R>>,
    ) -> laravel::Result<Json<Vec<RoleResource>>> {
        let choices = service.grantable_roles(actor.0.auth_id()).await?;

        Ok(Json(choices.into_iter().map(RoleResource::from).collect()))
    }
}
