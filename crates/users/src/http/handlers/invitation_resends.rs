//! Private code replacement requested by the original inviter.

use laravel::{
    axum::{body::Bytes, http::Uri},
    db,
    prelude::*,
    validation::InvalidInput,
};
use roles::Authorized;

use crate::{ResendInvitation, ResendInvitationAction, User, repository::InvitationRepository};

/// Resend requests for the injected invitation action.
pub(crate) struct InvitationResends;

#[api_docs_macros::documented(operations)]
impl InvitationResends {
    /// Resend an invitation.
    ///
    /// `POST /api/invitations/{invitation}/resend` queues a new code until the original deadline.
    /// Use the pending account ID from creation and send an empty body. Returns an empty 202.
    ///
    /// # Errors
    ///
    /// Guests receive 401. A failed CSRF check returns 419. The action checks the original inviter,
    /// current authority and original policy before rejecting submitted fields with 422.
    /// Changed role powers return 409, a retired invitation returns 404, and a second resend within a minute returns 429.
    #[utoipa::path(
        post, path = "/api/invitations/{invitation}/resend", tag = "Users",
        operation_id = "resendInvitation",
        params(("invitation" = String, Path, description = "Pending account ULID")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 202, description = "Invitation delivery queued"),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
            (status = 404, description = "Target not found"),
            (status = 409, description = "Invitation policy has changed"),
            (status = 419, description = "Request forgery check failed"),
            (status = 422, description = "Invalid input"),
            (status = 429, description = "Too many attempts"),
        )
    )]
    pub(crate) async fn store<I: InvitationRepository>(
        inviter: Authorized<User, ResendInvitation>,
        resend: Inject<ResendInvitationAction<I>>,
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

        db::transaction(async |tx| resend.execute(inviter.permit(), tx, input).await).await?;

        Ok(StatusCode::ACCEPTED)
    }
}
