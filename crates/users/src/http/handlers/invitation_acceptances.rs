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
    /// Activates the invited account and leaves the recipient signed out.
    ///
    /// # Errors
    ///
    /// Returns a field error for invalid input or an error if the account cannot be updated.
    pub(crate) async fn store(
        service: Inject<Service<R, I>>,
        Valid(input): Valid<Acceptance>,
    ) -> laravel::Result<StatusCode> {
        service.accept_invitation(&input.token, input.password).await?;

        Ok(StatusCode::NO_CONTENT)
    }
}
