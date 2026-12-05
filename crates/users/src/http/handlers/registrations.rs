//! Guest registration for a new, unverified user account.

use std::marker::PhantomData;

use laravel::prelude::*;

use crate::{
    AccountPassword, UserEmail, UserName,
    http::resources::CreatedAccount,
    repository::{InvitationRepository, UsersRepository},
    service::Service,
};

/// Public registration fields.
#[laravel::input]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    /// Display name of the account.
    #[validate(required, max_length(255))]
    name: UserName,

    /// Email address used for sign-in.
    #[validate(required, email, max_length(254))]
    email: UserEmail,

    /// Exact password chosen by the guest.
    password: AccountPassword,
}

/// Guest registration for the injected account service.
pub(crate) struct Registrations<S>(PhantomData<S>);

impl<R: UsersRepository, I: InvitationRepository> Registrations<Service<R, I>> {
    /// Creates an unverified account and leaves the caller signed out.
    ///
    /// # Errors
    ///
    /// Returns a field error for an invalid password or duplicate email, or an error if hashing or storage fails.
    pub(crate) async fn store(
        service: Inject<Service<R, I>>,
        Valid(input): Valid<Registration>,
    ) -> laravel::Result<(StatusCode, Json<CreatedAccount>)> {
        let user = service.register(input.name, input.email, input.password).await?;

        Ok((
            StatusCode::CREATED,
            Json(CreatedAccount {
                user: user.into(),
                roles: Vec::new(),
            }),
        ))
    }
}
