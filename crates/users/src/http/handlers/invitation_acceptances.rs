//! Guest acceptance of an invitation.

use std::marker::PhantomData;

use laravel::prelude::*;

use crate::{
    AccountPassword,
    repository::{InvitationRepository, UsersRepository},
    service::Service,
};

/// Credentials supplied by the recipient of the invitation.
#[laravel::input]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Acceptance {
    /// Code delivered to the invited email address.
    token: String,

    /// Initial password chosen by the recipient.
    password: AccountPassword,
}

/// Invitation acceptance for the injected account service.
pub(crate) struct InvitationAcceptances<S>(PhantomData<S>);

impl<R: UsersRepository, I: InvitationRepository> InvitationAcceptances<Service<R, I>> {
    /// `POST /api/invitations/accept` activates an invited account for a guest.
    ///
    /// Send only `token` (the emailed code) and `password` (15–128 characters,
    /// including any spaces at either end).
    ///
    /// ```json
    /// {
    ///   "token": "<code from email>",
    ///   "password": "a long example password"
    /// }
    /// ```
    ///
    /// Returns `204` with no body. Acceptance verifies the original address,
    /// sets the password and consumes the code. It assigns exactly the requested roles and leaves the recipient signed out.
    ///
    /// # Errors
    ///
    /// - `403` if already signed in. The existing session is preserved.
    /// - `422` for invalid or unexpected fields. An invalid password leaves the
    ///   code available for another attempt.
    /// - `429` after ten attempts per IP in a minute, including invalid submissions.
    ///   `Retry-After` gives the wait in seconds.
    ///
    /// The code expires 48 hours after issue. An unknown, used or expired
    /// code yields a generic `422` error on `token`. The same error applies
    /// if the address has changed, the inviter was deleted or the inviter
    /// has lost invitation or direct grant authority, or the requested roles now confer additional
    /// permissions or delegation powers. Hashing or storage errors roll back the activation.
    pub(crate) async fn store(
        service: Inject<Service<R, I>>,
        Valid(input): Valid<Acceptance>,
    ) -> laravel::Result<StatusCode> {
        service.accept_invitation(&input.token, input.password).await?;

        Ok(StatusCode::NO_CONTENT)
    }
}
