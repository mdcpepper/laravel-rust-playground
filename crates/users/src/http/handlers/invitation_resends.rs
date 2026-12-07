//! Private code replacement requested by the original inviter.

use std::marker::PhantomData;

use laravel::{
    axum::{body::Bytes, http::Uri},
    prelude::*,
    validation::InvalidInput,
};
use roles::Authorized;

use crate::{
    ResendInvitation, User,
    repository::{InvitationRepository, UsersRepository},
    service::Service,
};

/// Resend requests for the injected account service.
pub(crate) struct InvitationResends<S>(PhantomData<S>);

impl<R: UsersRepository, I: InvitationRepository> InvitationResends<Service<R, I>> {
    /// `POST /api/invitations/{invitation}/resend` queues a new code until the original deadline.
    /// Use the pending account ID from creation and send an empty body. Returns an empty 202.
    ///
    /// # Errors
    ///
    /// Guests receive 401. A failed CSRF check returns 419. The service checks the original inviter,
    /// current authority and original policy before rejecting submitted fields with 422.
    /// See [the service](Service::resend_invitation) for conflict, expiry and throttle responses.
    pub(crate) async fn store(
        inviter: Authorized<User, ResendInvitation>,
        service: Inject<Service<R, I>>,
        uri: Uri,
        body: Bytes,
    ) -> laravel::Result<StatusCode> {
        let input = if body.is_empty() && uri.query().is_none_or(str::is_empty) {
            Ok(())
        } else {
            Err(InvalidInput::new()
                .with("input", "Resending an invitation takes no fields.")
                .into())
        };

        service.resend_invitation(inviter.permit(), input).await?;

        Ok(StatusCode::ACCEPTED)
    }
}
