//! Creation and withdrawal of pending invitations.

use std::marker::PhantomData;

use laravel::{db, http::NoContent, prelude::*};
use roles::{ActingUser, Authorized, InvitationRoles, KeyArray, RoleKey};
use serde_json::Value;

use crate::{
    CancelInvitation, InviteUsers, User, UserEmail, UserName,
    actions::{cancel_invitation::Action as CancelInvitationAction, issue_invitation::Action as IssueInvitation},
    http::resources::CreatedInvitation,
    repository::{InvitationRepository, UsersRepository},
};

/// Fields an inviter can supply for a pending account.
#[laravel::input]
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
pub(crate) struct Invitations<S>(PhantomData<S>);

impl<R: UsersRepository, I: InvitationRepository> Invitations<IssueInvitation<R, I>> {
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
    /// The inviter stays signed in. The [scheduler](crate::invitations::deliver_pending)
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
    ///   [Uniqueness checks](UserEmail) ignore case and surrounding whitespace.
    ///
    /// Encryption or storage failures roll back both the account and the invitation.
    pub(crate) async fn store(
        inviter: Authorized<User, InviteUsers>,
        issue: Inject<IssueInvitation<R, I>>,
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

        let grants = match requested {
            Some(keys) => Some(ActingUser::permit::<InvitationRoles>(&inviter, keys).await?),
            None => None,
        };

        let (user, requested_roles) =
            db::transaction(async |tx| issue.execute(inviter.permit(), tx, grants.as_ref(), details).await).await?;

        Ok((
            StatusCode::CREATED,
            Json(CreatedInvitation {
                user: user.into(),
                requested_roles,
            }),
        ))
    }
}

impl<I: InvitationRepository> Invitations<CancelInvitationAction<I>> {
    /// `DELETE /api/invitations/{invitation}` withdraws the pending account identified
    /// by the `id` returned at creation. Returns an empty 204 and releases the address.
    ///
    /// # Errors
    ///
    /// Returns 401 for guests, 403 without current invitation authority or for another
    /// inviter, 404 for an invalid ID or a reservation that is no longer live,
    /// and 419 if the request fails CSRF protection. Storage failures roll back the release.
    pub(crate) async fn destroy(
        inviter: Authorized<User, CancelInvitation>,
        cancel: Inject<CancelInvitationAction<I>>,
    ) -> laravel::Result<NoContent> {
        db::transaction(async |tx| cancel.execute(inviter.permit(), tx).await).await?;

        Ok(NoContent)
    }
}
