//! Management of runtime role definitions.

use std::marker::PhantomData;

use laravel::{auth::Authenticatable, db, prelude::*, str::Ulid};

use crate::{
    EditRole, ManageRoles, RoleKey,
    actions::{CreateRoleAction, EditRoleAction, ListRolesAction},
    data::{RoleChanges, RoleDefinition},
    http::resources::RoleResource,
    permit::{Actor, AuthorizedUser},
    repository::RolesRepository,
};

/// JSON endpoints for managing runtime roles.
///
/// An account with `roles.manage` can edit any role, including one it
/// holds. Assigning a role to an account requires `roles.grant`.
/// Bearer requests also require the corresponding token scope.
///
/// Use [`Permissions::index`](super::Permissions::index) to discover the keys
/// available for the `permissions` array. Any declared key can be included, even `roles.manage` itself.
pub(crate) struct Roles<U, R>(PhantomData<(U, R)>);

#[api_docs_macros::documented(operations)]
impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Roles<U, R> {
    /// List role definitions.
    ///
    /// `GET /api/roles` returns `200` with an array of role definitions sorted by key.
    ///
    /// Requires `roles.manage` on the account and, for bearer requests, in the token's scopes.
    /// Each definition contains `key`, `name`, and the sorted sets `permissions` and `grantable_roles`.
    /// Follow a target key in this catalog to inspect its permissions and onward grant rules.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials and `403` for a missing grant or scope.
    /// Storage and permission decoding errors propagate.
    #[utoipa::path(
        get, path = "/api/roles", tag = "Roles",
        operation_id = "listRoles",
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "OK", body = Vec<RoleResource>),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
        )
    )]
    pub(crate) async fn index(
        actor: AuthorizedUser<U, ManageRoles, R>,
        action: Inject<ListRolesAction<R>>,
    ) -> laravel::Result<Json<Vec<RoleResource>>> {
        let roles = db::transaction(async |tx| action.execute(actor.permit(), tx).await).await?;

        Ok(Json(roles.into_iter().map(RoleResource::from).collect()))
    }

    /// Create a role.
    ///
    /// `POST /api/roles` creates an unassigned role and returns `201` with its definition.
    ///
    /// Requires `roles.manage` on the account and, for bearer requests, in the token's scopes.
    /// Supply a key, name and permissions. The optional `grantable_roles` defaults to an empty set.
    /// For a host that declares `users.list`, this request
    /// and its response have the same JSON body.
    ///
    /// ```json
    /// {
    ///   "key": "night-auditors",
    ///   "name": "Night auditors",
    ///   "permissions": ["users.list"],
    ///   "grantable_roles": []
    /// }
    /// ```
    ///
    /// The key is unique and immutable. It starts with an ASCII letter or digit
    /// and may also contain dots, hyphens and underscores. Keys and display names
    /// have a 255-character limit. Names must be nonblank and free of control characters.
    /// Both arrays are sorted and deduplicated in the response. Grant targets must
    /// exist or be the role being created. Rules take effect when the source supplies `roles.grant`.
    ///
    /// # Errors
    ///
    /// - `401` for missing or invalid credentials.
    /// - `403` for a missing grant, missing scope or failed session CSRF check. These checks precede field errors.
    /// - `422` for invalid or unknown fields, a duplicate key, an undeclared permission or an unknown target.
    ///
    /// A storage failure rolls back the definition, permission mappings and grant rules.
    #[utoipa::path(
        post, path = "/api/roles", tag = "Roles",
        operation_id = "createRole",
        request_body = RoleDefinition,
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 201, description = "Role created", body = RoleResource),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission or request forgery check failed"),
            (status = 422, description = "Invalid input"),
        )
    )]
    pub(crate) async fn store(
        actor: AuthorizedUser<U, ManageRoles, R>,
        action: Inject<CreateRoleAction<R>>,
        input: laravel::Result<Valid<RoleDefinition>>,
    ) -> laravel::Result<(StatusCode, Json<RoleResource>)> {
        let role =
            db::transaction(async |tx| action.execute(actor.permit(), tx, input.map(|Valid(role)| role)).await).await?;

        Ok((StatusCode::CREATED, Json(role.into())))
    }

    /// Edit a role.
    ///
    /// `PATCH /api/roles/{role}` returns `200` with the updated definition.
    ///
    /// Requires `roles.manage` on the account and, for bearer requests, in the token's scopes.
    /// Use the stable key in the URL. The optional `name`, `permissions` and `grantable_roles`
    /// fields follow the rules for `POST /api/roles`. Omitted fields stay
    /// unchanged. A supplied array replaces its set. Send `{"grantable_roles":[]}`
    /// to clear all outgoing rules. The response contains the complete definition.
    ///
    /// Changes apply to the next session or bearer request. Removing your
    /// last grant of `roles.manage` ends your access to the management endpoints.
    ///
    /// # Errors
    ///
    /// - `401` for missing or invalid credentials.
    /// - `403` for a missing grant, missing scope or failed session CSRF check.
    /// - `404` for a malformed or unknown role key.
    /// - `422` for invalid fields, undeclared permissions or extra fields such as `key`.
    ///
    /// Authorization and target checks take precedence over field errors.
    /// A failed edit preserves the definition and its assignments.
    #[utoipa::path(
        patch, path = "/api/roles/{role}", tag = "Roles",
        operation_id = "updateRole",
        params(("role" = String, Path, description = "Stable role key")),
        request_body = RoleChanges,
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "OK", body = RoleResource),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission or request forgery check failed"),
            (status = 404, description = "Target not found"),
            (status = 422, description = "Invalid input"),
        )
    )]
    pub(crate) async fn update(
        actor: Actor<U, R>,
        role: laravel::Result<Params<RoleKey>>,
        action: Inject<EditRoleAction<R>>,
        request: laravel::Result<Request>,
    ) -> laravel::Result<Json<RoleResource>> {
        let permit = actor.permit::<EditRole>(role).await?;

        let changes = match request {
            Ok(request) => request.validate::<RoleChanges>().await.map_err(Into::into),
            Err(error) => Err(error),
        };

        let role = db::transaction(async |tx| action.execute(&permit, tx, changes).await).await?;

        Ok(Json(role.into()))
    }

    /// Edit the role with the key grantable.
    ///
    /// Edits the role at the literal discovery path, which takes routing precedence over `{role}`.
    ///
    /// # Errors
    ///
    /// Returns the same authorization, field and storage errors as `PATCH /api/roles/{role}`.
    #[utoipa::path(
        patch, path = "/api/roles/grantable", tag = "Roles",
        operation_id = "updateGrantableRole",
        request_body = RoleChanges,
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "OK", body = RoleResource),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission or request forgery check failed"),
            (status = 404, description = "Target not found"),
            (status = 422, description = "Invalid input"),
        )
    )]
    pub(crate) async fn update_grantable(
        actor: Actor<U, R>,
        action: Inject<EditRoleAction<R>>,
        request: laravel::Result<Request>,
    ) -> laravel::Result<Json<RoleResource>> {
        Self::update(actor, Ok(Params(RoleKey::new("grantable"))), action, request).await
    }
}
