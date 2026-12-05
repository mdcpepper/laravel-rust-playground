//! Management of runtime role definitions.

use std::marker::PhantomData;

use laravel::{auth::Authenticatable, prelude::*, str::Ulid};

use crate::{
    EditRole, ManageRoles,
    data::{RoleChanges, RoleDefinition},
    http::{authorized::AuthorizedUser, resources::RoleResource},
    repository::RolesRepository,
    service::Service,
};

/// JSON endpoints for managing runtime roles.
///
/// A signed-in account with `roles.manage` can edit any role, including one it
/// holds. Assigning a role to an account requires `roles.grant`.
///
/// Use [`Permissions::index`](super::Permissions::index) to discover the keys
/// available for the `permissions` array. Duplicate selections count once.
/// Both writes reject unknown fields and undeclared permissions with `422` field errors.
pub(crate) struct Roles<U, S>(PhantomData<(U, S)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Roles<U, Service<R>> {
    /// `GET /api/roles` returns `200` with an array of role definitions sorted by key.
    ///
    /// Each definition contains `key`, `name` and a sorted `permissions` array.
    ///
    /// # Errors
    ///
    /// Returns a policy denial or a storage error.
    pub(crate) async fn index(
        manager: AuthorizedUser<U, ManageRoles, R>,
        service: Inject<Service<R>>,
    ) -> laravel::Result<Json<Vec<RoleResource>>> {
        let roles = service.definitions(manager.permit()).await?;
        Ok(Json(roles.into_iter().map(RoleResource::from).collect()))
    }

    /// `POST /api/roles` creates an unassigned role and returns `201` with its definition.
    ///
    /// All three fields are required. For a host that declares `users.list`, a
    /// request body can look like this.
    ///
    /// ```json
    /// {"key":"night-auditors","name":"Night auditors","permissions":["users.list"]}
    /// ```
    ///
    /// The key is unique and immutable. It starts with an ASCII letter or digit
    /// and may also contain dots, hyphens and underscores. Keys and display names
    /// have a 255-character limit. Names must be nonblank and free of control characters.
    ///
    /// # Errors
    ///
    /// Returns a policy denial, field errors or a storage error.
    pub(crate) async fn store(
        manager: AuthorizedUser<U, ManageRoles, R>,
        service: Inject<Service<R>>,
        input: laravel::Result<Valid<RoleDefinition>>,
    ) -> laravel::Result<(StatusCode, Json<RoleResource>)> {
        let role = service
            .create_role(manager.permit(), input.map(|Valid(role)| role))
            .await?;
        Ok((StatusCode::CREATED, Json(role.into())))
    }

    /// `PATCH /api/roles/{role}` returns `200` with the updated definition.
    ///
    /// Use the stable key in the URL. Send `name`, `permissions` or both.
    /// Omitted fields stay unchanged. A supplied array replaces the whole
    /// permission set. Send `{"permissions":[]}` to clear it.
    ///
    /// Existing sessions see the changes on their next request. Removing your
    /// last grant of `roles.manage` ends your access to the management endpoints.
    ///
    /// # Errors
    ///
    /// Returns a policy denial, `404` for an unknown key, field errors or a storage error.
    pub(crate) async fn update(
        manager: AuthorizedUser<U, EditRole, R>,
        service: Inject<Service<R>>,
        input: laravel::Result<Valid<RoleChanges>>,
    ) -> laravel::Result<Json<RoleResource>> {
        let role = service
            .edit_role(manager.permit(), input.map(|Valid(changes)| changes))
            .await?;
        Ok(Json(role.into()))
    }
}
