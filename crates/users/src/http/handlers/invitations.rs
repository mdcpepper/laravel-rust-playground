//! Creation and withdrawal of pending invitations.

use laravel::{db, http::NoContent, prelude::*};
use roles::{ActingUser, Authorized, KeyArray, RoleKey};
use serde_json::Value;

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
    /// Requires a signed-in account with `users.invite`. Send a nonblank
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
    /// The inviter stays signed in. The scheduler
    /// emails the one-time code separately. It expires 48 hours after issue.
    /// At that instant a new invitation may reserve the address with a fresh account and code.
    ///
    /// ```json
    /// {
    ///   "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    ///   "name": "Alex Lee",
    ///   "email": "alex@example.com",
    ///   "requested_roles": ["auditor"]
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// - `401` for guests or `403` without permission, before field errors.
    /// - `419` if the request fails the CSRF check.
    /// - `422` on `roles` if it is present and is not an array, including `null`.
    /// - `422` for invalid fields, an invalid or unknown role key or extra fields such as
    ///   `password` or `inviter_id`. An address already in use is an `email` error.
    ///   Uniqueness checks ignore case and surrounding whitespace.
    ///
    /// Encryption or storage failures roll back both the account and the invitation.
    #[utoipa::path(
        post, path = "/api/invitations", tag = "Users",
        operation_id = "inviteUser",
        request_body = Invitation,
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 201, description = "Invitation created", body = CreatedInvitation),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
            (status = 419, description = "Request forgery check failed"),
            (status = 422, description = "Invalid input"),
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
    /// by the `id` returned at creation. Returns an empty 204 and releases the address.
    ///
    /// # Errors
    ///
    /// Returns 401 for guests, 403 without current invitation authority or for another
    /// inviter, 404 for an invalid ID or a reservation that is no longer live,
    /// and 419 if the request fails CSRF protection. Storage failures roll back the release.
    #[utoipa::path(
        delete, path = "/api/invitations/{invitation}", tag = "Users",
        operation_id = "cancelInvitation",
        params(("invitation" = String, Path, description = "Pending account ULID")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 204, description = "No content"),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
            (status = 404, description = "Target not found"),
            (status = 419, description = "Request forgery check failed"),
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
