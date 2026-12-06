//! Creation of a pending invitation.

use std::marker::PhantomData;

use laravel::{prelude::*, validation::InvalidInput};
use roles::Authorized;

use crate::{
    InviteUsers, User, UserEmail, UserName,
    http::resources::CreatedInvitation,
    repository::{InvitationRepository, UsersRepository},
    service::Service,
};

/// Fields an inviter can supply for a roleless account.
#[laravel::input]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
pub(crate) struct Invitation {
    /// Display name of the invitee.
    name: UserName,

    /// Address to receive the invitation.
    email: UserEmail,

    /// May be omitted or supplied as an empty array.
    #[serde(default)]
    roles: Vec<String>,
}

/// Invitation creation for the injected account service.
pub(crate) struct Invitations<S>(PhantomData<S>);

impl<R: UsersRepository, I: InvitationRepository> Invitations<Service<R, I>> {
    /// `POST /api/invitations` reserves an address and queues an invitation email.
    ///
    /// Requires a signed-in account with `users.invite`. Send a nonblank
    /// `name` of up to 255 characters and a valid `email` of up to 254.
    /// Both are trimmed. Omit `roles` or send an empty array.
    ///
    /// ```json
    /// {"name": "Alex Lee", "email": "alex@example.com"}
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
    ///   "requested_roles": []
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// - `401` for guests or `403` without permission, before field errors.
    /// - `419` if the request fails the CSRF check.
    /// - `422` for invalid fields, a nonempty role list or extra fields such as
    ///   `password` or `inviter_id`. An address already in use is an `email` error.
    ///   [Uniqueness checks](UserEmail) ignore case and surrounding whitespace.
    ///
    /// Encryption or storage failures roll back both the account and the invitation.
    pub(crate) async fn store(
        inviter: Authorized<User, InviteUsers>,
        service: Inject<Service<R, I>>,
        Valid(input): Valid<Invitation>,
    ) -> laravel::Result<(StatusCode, Json<CreatedInvitation>)> {
        if !input.roles.is_empty() {
            return Err(InvalidInput::new()
                .with("roles", "Invitations cannot request roles yet.")
                .into());
        }

        let user = service.invite(inviter.permit(), input.name, input.email).await?;

        Ok((
            StatusCode::CREATED,
            Json(CreatedInvitation {
                user: user.into(),
                requested_roles: [],
            }),
        ))
    }
}
