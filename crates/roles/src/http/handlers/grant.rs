//! Granting a role to an individual account.

use laravel::{container::Inject, db, http::Request, validation::ValidationError};

use kernel::api_errors::{ApiError, ValidationErrors};

use crate::{
    GrantRoles, RoleKey, actions::GrantRoleAction, data::RequestedRole, http::responses::RoleGrantResponse,
    permit::AuthorizedUser, repository::RolesRepository,
};

/// A single role to assign to the account identified by the route.
#[laravel::input]
#[derive(utoipa::ToSchema, Debug)]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
#[schema(description = "A role key from `GET /api/roles/grantable`.")]
struct GrantRole {
    /// Role requested by the actor.
    #[validate(required)]
    role: RoleKey,
}

/// Reads the role for authorization when the full request has field errors.
#[laravel::input]
struct SubmittedRole {
    /// Role named in the rejected request.
    role: RoleKey,
}

/// Role grants for the host's guard identity and injected grant action.
pub(crate) struct RoleGrants;

#[api_docs_macros::documented(operations)]
impl RoleGrants {
    /// Grant a role to an account.
    ///
    /// `POST /api/users/{user}/roles` assigns a defined role to another account.
    ///
    /// Supply the recipient's ULID in the URL. The JSON body accepts only
    /// `role`, the role's stable key. The verified account must hold one role
    /// with `roles.grant` and a direct rule for that key. Splitting these
    /// across roles or following a chain of rules cannot authorize a grant.
    /// A bearer token must include `roles.grant`.
    ///
    /// # Grant a role to a listed account
    ///
    /// Call `GET /api/users` with `users.list` to find the recipient. If you use
    /// one bearer token for both requests, it needs both scopes. Each `data[].id`
    /// is a lowercase 26-character ULID. The route accepts either case.
    ///
    /// ```json
    /// {
    ///   "data": [
    ///     {
    ///       "id": "01arz3ndektsv4rrffq69g5fav",
    ///       "name": "Alex Lee",
    ///       "email": "alex@example.com"
    ///     }
    ///   ]
    /// }
    /// ```
    ///
    /// Use that ID to grant the `auditor` role.
    ///
    /// ```http
    /// POST /api/users/01arz3ndektsv4rrffq69g5fav/roles HTTP/1.1
    /// Authorization: Bearer <token>
    /// Content-Type: application/json
    ///
    /// {"role": "auditor"}
    /// ```
    ///
    /// Each attempt rechecks the grant, including retries. An authorized
    /// request returns `201` for a new assignment or `200` if the recipient
    /// already holds the role. Both responses contain the same fields.
    ///
    /// ```json
    /// {"user_id": "01arz3ndektsv4rrffq69g5fav", "role": "auditor"}
    /// ```
    ///
    /// # Errors
    ///
    /// - `401` for missing or invalid credentials.
    /// - `403` for a missing permission, scope or direct rule, a grant to
    ///   yourself, or a failed session CSRF check.
    /// - `404` for an invalid or overflowing ULID, a missing account or a pending invitee.
    /// - `422` on `role` for a missing, malformed or unknown key, or on an
    ///   unexpected body field even when its value is `null`. A rejected grant
    ///   leaves all assignments unchanged.
    ///
    /// The request needs `roles.grant` before the API parses the recipient ID.
    /// Authorization and recipient checks take precedence over field errors.
    /// Database failures propagate without creating an assignment.
    #[utoipa::path(
        post, path = "/api/users/{user}/roles", tag = "Roles",
        operation_id = "grantRole",
        summary = "Assign a role to a user",
        description = "Use the recipient's `id` from `GET /api/users` and a role key from `GET /api/roles/grantable`. \
            You can repeat the request safely. The API checks your access on every attempt.\n\n\
            One of your roles must both include `roles.grant` and allow you to assign the requested role directly.",
        params(("user" = String, Path, description = "Recipient's account ULID")),
        request_body(content = GrantRole, example = json!({"role": "auditor"})),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 201, description = "Role assigned", body = crate::http::resources::UserRoleResource),
            (status = 200, description = "Already assigned", body = crate::http::resources::UserRoleResource),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Self-assignment, missing permission or scope, or failed CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 404, description = "The account ID is invalid, unknown or belongs to a pending invitee.",
                body = ApiError, example = json!(ApiError::NOT_FOUND)),
            (status = 422, description = "Send only `role` with an existing role key.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example("role", "The selected role is invalid."))),
        )
    )]
    pub(crate) async fn store<U, R: RolesRepository>(
        actor: AuthorizedUser<U, GrantRoles, R>,
        action: Inject<GrantRoleAction<R>>,
        request: laravel::Result<Request>,
    ) -> laravel::Result<RoleGrantResponse> {
        let role = requested_role(request).await;

        let grant = db::transaction(async |tx| action.execute(actor.permit(), tx, role).await).await?;

        Ok(RoleGrantResponse::from(grant))
    }
}

/// Keeps field errors with a readable role so its direct grant rule can be checked first.
///
/// # Errors
///
/// Returns the original request error if the role cannot be read or validation cannot run.
async fn requested_role(request: laravel::Result<Request>) -> laravel::Result<RequestedRole> {
    let request = request?;

    let errors = match request.validate::<GrantRole>().await {
        Ok(input) => return Ok(input.role.into()),
        Err(ValidationError::Invalid(errors)) => errors,
        Err(ValidationError::Failed(error)) => return Err(error),
    };

    match request.parse::<SubmittedRole>() {
        Ok(input) => Ok(RequestedRole {
            key: input.role,
            field_validation: Err(errors),
        }),
        Err(_) => Err(errors.into()),
    }
}

/// Exercises the grant handler when the repository fails.
#[cfg(test)]
mod tests {
    use laravel::{db, prelude::route, testing::prelude::*};

    use crate::{
        actions::GrantRoleAction,
        permit::ResolvePermissionsAction,
        repository::MockRolesRepository,
        testing::{TestAccount, allow_role_grants, mock_roles_app},
    };

    use super::RoleGrants;

    /// A failed repository write returns an error without an assignment in the response.
    #[laravel::test(app = mock_roles_app)]
    async fn a_grant_error_fails_the_response(app: Application) -> laravel::Result<()> {
        let actor = TestAccount::persist().await?;
        let recipient = TestAccount::persist().await?;

        allow_role_grants("coordinators").await?;

        db::table("role_grant_rules")
            .insert(db::values! {source: "coordinators", target: "reviewers"})
            .await?;

        db::table("user_roles")
            .insert(db::values! {user_id: actor.id, role: "coordinators"})
            .await?;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_grant()
            .once()
            .return_once(|_| Err(laravel::Error::msg("role grant failed")));

        app.swap(GrantRoleAction { repository });

        let mut permissions = MockRolesRepository::new();

        permissions
            .expect_permissions()
            .once()
            .return_once(|_, _| Ok(vec![crate::GrantRoles::PERMISSION]));

        app.swap(ResolvePermissionsAction {
            repository: permissions,
        });

        app.post(route!(
            RoleGrants::store::<TestAccount, MockRolesRepository>,
            recipient.id
        )?)
        .acting_as(&actor)
        .json(json!({ "role": "reviewers" }))
        .await
        .assert_status(500)
        .assert_json_missing_path("role");

        Ok(())
    }
}
