//! Management of runtime role definitions.

use std::marker::PhantomData;

use laravel::{
    auth::Authenticatable,
    db,
    pagination::{self, Paginator},
    prelude::*,
    str::Ulid,
    validation::ValidatesRequest,
};
use serde::de::DeserializeOwned;

use kernel::api_errors::{ApiError, ValidationErrors};
use kernel::pagination::PageSchema;

use crate::{
    EditRole, ManageRoles, RoleKey,
    actions::{CreateRoleAction, EditRoleAction, ListRoles, ListRolesAction},
    data::{RoleChanges, RoleDefinition},
    http::resources::RoleResource,
    permit::{Actor, AuthorizedUser},
    repository::{RoleCatalogRepository, RolesRepository},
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
    /// `GET /api/roles` returns `200` with up to 15 role definitions in `data`, sorted
    /// by key. Use `?page=2` or follow `next_page_url` to read the next page.
    /// Missing, invalid and zero page numbers select page 1. Page numbers are capped
    /// at 4,294,967,295. A page past the end keeps the catalog total and has empty `data`.
    ///
    /// Requires `roles.manage` on the account and, for bearer requests, in the token's scopes.
    /// Each definition contains `key`, `name`, and the sorted sets `permissions` and `grantable_roles`.
    /// Follow a target key in this catalog to inspect its permissions and onward grant rules.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials and `403` for a missing grant or scope.
    /// A storage or decoding error fails the entire response.
    #[utoipa::path(
        get, path = "/api/roles", tag = "Roles",
        operation_id = "listRoles",
        summary = "List all roles",
        description = "Review the permissions and assignment rules for every role. \
            To show only roles you can assign, use `GET /api/roles/grantable`.\n\nRequires `roles.manage`.",
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "Up to 15 roles sorted by key.", body = PageSchema<RoleResource>,
                example = json!(PageSchema::example("/api/roles", vec![RoleResource::example()]))),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "The account or bearer token lacks `roles.manage`.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
        )
    )]
    pub(crate) async fn index<C: RoleCatalogRepository>(
        actor: Actor<U, R>,
        action: Inject<ListRolesAction<C>>,
    ) -> laravel::Result<Json<Paginator<RoleResource>>> {
        let permit = actor.permit::<ListRoles>(pagination::current_page()).await?;

        db::transaction(async |tx| {
            let page = action.execute(&permit, tx).await?;

            page.into_json(RoleResource::from).await
        })
        .await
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
        summary = "Create a role",
        description = "Choose a permanent `key` and select `permissions` from `GET /api/permissions`. \
            Use `grantable_roles` to list the roles a holder can assign when this role includes `roles.grant`. \
            You can include the new role's own key.\n\nRequires `roles.manage`. Assign the role to users separately.",
        request_body(
            content = RoleDefinition,
            example = json!({"key": "auditor", "name": "Auditor", "permissions": ["users.list"]})
        ),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 201, description = "Role created", body = RoleResource),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Missing `roles.manage` or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 422, description = "Check for a duplicate key, unknown permission or role, or invalid fields.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example("key", "This role key is already in use."))),
        )
    )]
    pub(crate) async fn store(
        actor: AuthorizedUser<U, ManageRoles, R>,
        action: Inject<CreateRoleAction<R>>,
        request: laravel::Result<Request>,
    ) -> laravel::Result<(StatusCode, Json<RoleResource>)> {
        let input = validate_role::<RoleDefinition>(request).await;

        let role = db::transaction(async |tx| action.execute(actor.permit(), tx, input).await).await?;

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
        summary = "Update a role",
        description = "Send only the fields you want to change. Each array replaces the entire list. \
            Send `[]` to clear a list. The role key is permanent.\n\n\
            Requires `roles.manage`. Changes apply on the next request, including to your own access.",
        params(("role" = String, Path, description = "Stable role key")),
        request_body(content = RoleChanges, example = json!({"name": "Senior auditor", "grantable_roles": []})),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "The complete updated role.", body = RoleResource,
                example = json!({
                    "key": "auditor", "name": "Senior auditor", "permissions": ["users.list"], "grantable_roles": []
                })),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Missing `roles.manage` or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 404, description = "The role key is invalid or unknown.",
                body = ApiError, example = json!(ApiError::NOT_FOUND)),
            (status = 422, description = "Check for invalid fields, unknown keys or an attempt to change `key`.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example(
                    "permissions", "Choose only permissions declared by the application."
                ))),
        )
    )]
    pub(crate) async fn update(
        actor: Actor<U, R>,
        role: laravel::Result<Params<RoleKey>>,
        action: Inject<EditRoleAction<R>>,
        request: laravel::Result<Request>,
    ) -> laravel::Result<Json<RoleResource>> {
        let permit = actor.permit::<EditRole>(role).await?;

        let changes = validate_role::<RoleChanges>(request).await;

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
        summary = "Update the role with key grantable",
        description = "This updates only the role whose key is `grantable`. To change which roles another role \
            can assign, send `grantable_roles` to `PATCH /api/roles/{role}` using that role's key.\n\n\
            Requires `roles.manage`. Omitted fields stay unchanged. Each array replaces the entire list.",
        request_body(content = RoleChanges, example = json!({"name": "Grantable"})),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "The complete updated role.", body = RoleResource,
                example = json!({"key": "grantable", "name": "Grantable", "permissions": [], "grantable_roles": []})),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Missing `roles.manage` or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 404, description = "No role has the key `grantable`.",
                body = ApiError, example = json!(ApiError::NOT_FOUND)),
            (status = 422, description = "Check for invalid fields, unknown keys or an attempt to change `key`.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example(
                    "permissions", "Choose only permissions declared by the application."
                ))),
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

/// Keeps field errors in the action input so the locked permission check takes precedence.
///
/// # Errors
///
/// Returns the original request or validation error.
async fn validate_role<T: DeserializeOwned + ValidatesRequest + Send>(
    request: laravel::Result<Request>,
) -> laravel::Result<T> {
    request?.validate().await.map_err(Into::into)
}
