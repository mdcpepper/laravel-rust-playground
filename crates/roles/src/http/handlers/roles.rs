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
/// available for the `permissions` array. Managers may select any declared
/// key, including `roles.manage`.
pub(crate) struct Roles<U, S>(PhantomData<(U, S)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Roles<U, Service<R>> {
    /// `GET /api/roles` returns `200` with an array of role definitions sorted by key.
    ///
    /// Requires a signed-in account with `roles.manage`. Each definition
    /// contains `key`, `name` and a sorted `permissions` array. Roles with
    /// no permissions are included.
    ///
    /// # Errors
    ///
    /// Returns `401` for guests or `403` without permission.
    /// Storage and permission decoding errors propagate.
    pub(crate) async fn index(
        manager: AuthorizedUser<U, ManageRoles, R>,
        service: Inject<Service<R>>,
    ) -> laravel::Result<Json<Vec<RoleResource>>> {
        let roles = service.definitions(manager.permit()).await?;

        Ok(Json(roles.into_iter().map(RoleResource::from).collect()))
    }

    /// `POST /api/roles` creates an unassigned role and returns `201` with its definition.
    ///
    /// Requires a signed-in account with `roles.manage`. All three fields
    /// are required. For a host that declares `users.list`, this request
    /// and its response have the same JSON body.
    ///
    /// ```json
    /// {
    ///   "key": "night-auditors",
    ///   "name": "Night auditors",
    ///   "permissions": ["users.list"]
    /// }
    /// ```
    ///
    /// The key is unique and immutable. It starts with an ASCII letter or digit
    /// and may also contain dots, hyphens and underscores. Keys and display names
    /// have a 255-character limit. Names must be nonblank and free of control characters.
    /// The response sorts and deduplicates `permissions`. An empty array is valid.
    ///
    /// # Errors
    ///
    /// - `401` for guests or `403` without permission, before field errors.
    /// - `419` if the request fails the CSRF check.
    /// - `422` for invalid or unknown fields, a duplicate key or an undeclared permission.
    ///
    /// A storage failure rolls back the definition and its permission mappings.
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
    /// Requires a signed-in account with `roles.manage`. Use the stable key
    /// in the URL. Both `name` and `permissions` are optional and follow
    /// the [creation rules](Self::store). Omitted fields stay unchanged.
    /// A supplied array replaces the whole set. Send `{"permissions":[]}`
    /// to clear it. The response includes `key`, `name` and sorted, distinct
    /// `permissions`.
    ///
    /// Existing sessions see the changes on their next request. Removing your
    /// last grant of `roles.manage` ends your access to the management endpoints.
    ///
    /// # Errors
    ///
    /// - `401` for guests or `403` without permission.
    /// - `404` for a malformed or unknown role key.
    /// - `419` if the request fails the CSRF check.
    /// - `422` for invalid fields, undeclared permissions or extra fields such as `key`.
    ///
    /// Authorization and target checks take precedence over field errors.
    /// A failed edit preserves the definition and its assignments.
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
