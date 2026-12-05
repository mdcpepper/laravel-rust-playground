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

    /// Reserved for staged role grants. The list must be empty.
    #[serde(default)]
    roles: Vec<String>,
}

/// Invitation creation for the injected account service.
pub(crate) struct Invitations<S>(PhantomData<S>);

impl<R: UsersRepository, I: InvitationRepository> Invitations<Service<R, I>> {
    /// Creates a pending account and queues its invitation email.
    ///
    /// # Errors
    ///
    /// Returns an authorization, input, encryption or storage error.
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
