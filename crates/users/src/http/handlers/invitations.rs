//! Creation and withdrawal of pending invitations.

use laravel::{db, http::NoContent, prelude::*};
use serde_json::Value;

use kernel::api_errors::{ApiError, ValidationErrors};
use roles::{ActingUser, Authorized, KeyArray, RoleKey};

use crate::{
    CancelInvitation, CancelInvitationAction, InviteUsers, InviteWithRoles, IssueInvitationAction, User, UserEmail,
    UserName,
    http::resources::CreatedInvitation,
    repository::{InvitationRepository, UsersRepository},
};

/// Fields an inviter can supply for a pending account.
#[laravel::input]
#[derive(utoipa::ToSchema)]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
#[schema(description = "Use the recipient's name and email. Omit `roles` or send `[]` to invite without roles.")]
pub(crate) struct Invitation {
    /// Display name of the invitee.
    name: UserName,

    /// Address to receive the invitation.
    email: UserEmail,

    /// Stable keys requested for assignment on acceptance.
    #[serde(default)]
    #[validate(KeyArray)]
    roles: Vec<RoleKey>,
}

/// Reads valid targets even when the full body has field errors. Only used on rejected input.
#[laravel::input]
struct SubmittedRoles {
    /// Preserve the submitted shape so numeric-keyed objects cannot become grant targets.
    #[serde(default)]
    roles: Value,
}

impl SubmittedRoles {
    /// Preserves the grant requirement for a nonempty list while retaining each decodable target.
    fn targets(self) -> Option<Vec<RoleKey>> {
        let roles = self.roles.as_array()?;

        if roles.is_empty() {
            return None;
        }

        Some(roles.iter().filter_map(Value::as_str).map(RoleKey::new).collect())
    }
}

/// Invitation resource actions for the selected dependencies.
pub(crate) struct Invitations;

#[api_docs_macros::documented(operations)]
impl Invitations {
    /// Invite a user.
    ///
    /// `POST /api/invitations` reserves an address and queues an invitation email.
    ///
    /// Requires `users.invite` and, when offering roles, `roles.grant`.
    /// A bearer token must cover every required permission. Send a nonblank
    /// `name` of up to 255 characters and a valid `email` of up to 254.
    /// Both are trimmed. Omit `roles` or send `[]` to invite without roles.
    /// When supplied, `roles` must be a JSON array of stable role keys. Each key needs a direct grant
    /// path from one of the inviter’s assigned roles with `roles.grant`. Duplicates collapse in the sorted response.
    ///
    /// ```json
    /// {"name": "Alex Lee", "email": "alex@example.com", "roles": ["auditor"]}
    /// ```
    ///
    /// Returns `201` once the pending account and delivery are stored.
    /// Session callers stay signed in. Bearer requests create no session.
    /// The scheduler emails the one-time code separately. It expires 48 hours after issue.
    /// At that instant a new invitation may reserve the address with a fresh account and code.
    ///
    /// ```json
    /// {
    ///   "id": "01arz3ndektsv4rrffq69g5fav",
    ///   "name": "Alex Lee",
    ///   "email": "alex@example.com",
    ///   "requested_roles": ["auditor"]
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// - `401` for missing or invalid credentials.
    /// - `403` for insufficient grants, missing scopes or a failed session CSRF check.
    ///   These denials take precedence over field errors.
    /// - `422` on `roles` if it is present and is not an array, including `null`.
    /// - `422` for invalid fields, an invalid or unknown role key or extra fields such as
    ///   `password` or `inviter_id`. An address already in use is an `email` error.
    ///   Uniqueness checks ignore case and surrounding whitespace.
    ///
    /// Encryption or storage failures roll back both the account and the invitation.
    #[utoipa::path(
        post, path = "/api/invitations", tag = "Users",
        operation_id = "inviteUser",
        summary = "Invite a user by email",
        description = "Reserve an email address for 48 hours and send a one-time code to the recipient. \
            Keep the returned `id` to resend or cancel the invitation.\n\n\
            Requires `users.invite`. To offer roles, you also need `roles.grant`. \
            Choose keys from `GET /api/roles/grantable`. The recipient gets those roles on acceptance.",
        request_body(
            content = Invitation,
            example = json!({"name": "Alex Lee", "email": "alex@example.com", "roles": ["auditor"]})
        ),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 201, description = "Invitation created and email queued.", body = CreatedInvitation),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Missing invite permission, role assignment rights or token scopes, \
                or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 422, description = "Check for an email already in use, invalid fields or unknown role keys. \
                If supplied, `roles` must be an array.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example("email", "This email address is already in use."))),
        )
    )]
    pub(crate) async fn store<R: UsersRepository, I: InvitationRepository>(
        inviter: ActingUser<User>,
        issue: Inject<IssueInvitationAction<R, I>>,
        request: Request,
    ) -> laravel::Result<(StatusCode, Json<CreatedInvitation>)> {
        let (requested, details) = match request.validate::<Invitation>().await {
            Ok(input) => (
                (!input.roles.is_empty()).then_some(input.roles),
                Ok((input.name, input.email)),
            ),
            Err(error) => {
                let roles = request.parse::<SubmittedRoles>().ok().and_then(SubmittedRoles::targets);

                (roles, Err(error.into()))
            }
        };

        let (user, requested_roles) = if let Some(keys) = requested {
            let permit = inviter.permit::<InviteWithRoles>(keys).await?;

            db::transaction(async |tx| issue.execute(&permit, tx, details).await).await?
        } else {
            let permit = inviter.permit::<InviteUsers>(()).await?;

            db::transaction(async |tx| issue.execute(&permit, tx, details).await).await?
        };

        Ok((
            StatusCode::CREATED,
            Json(CreatedInvitation {
                user: user.into(),
                requested_roles,
            }),
        ))
    }

    /// Cancel a pending invitation.
    ///
    /// `DELETE /api/invitations/{invitation}` withdraws the pending account identified
    /// by the `id` returned at creation. Returns an empty `204` and releases the address.
    /// The verified account must be the original inviter and still hold
    /// `users.invite`. A bearer token must include that scope.
    ///
    /// # Errors
    ///
    /// - `401` for missing or invalid credentials.
    /// - `403` for another inviter, a missing grant or scope, or a failed session CSRF check.
    /// - `404` for an invalid ID or a reservation that is no longer live.
    ///
    /// Storage failures roll back the release.
    #[utoipa::path(
        delete, path = "/api/invitations/{invitation}", tag = "Users",
        operation_id = "cancelInvitation",
        summary = "Cancel an invitation",
        description = "Withdraw a pending invitation to invalidate its code and release the email address. \
            Only the original inviter with `users.invite` can cancel it.",
        params(("invitation" = String, Path, description = "The `id` returned when you created the invitation")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 204, description = "The email address is available for registration or another invitation."),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Different inviter, missing `users.invite` or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 404, description = "The ID is invalid or the invitation is no longer pending.",
                body = ApiError, example = json!(ApiError::NOT_FOUND)),
        )
    )]
    pub(crate) async fn destroy<I: InvitationRepository>(
        inviter: Authorized<User, CancelInvitation>,
        cancel: Inject<CancelInvitationAction<I>>,
    ) -> laravel::Result<NoContent> {
        db::transaction(async |tx| cancel.execute(inviter.permit(), tx).await).await?;

        Ok(NoContent)
    }
}
