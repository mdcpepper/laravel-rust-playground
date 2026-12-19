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
    /// Use the pending account ID from creation and send an empty body. Returns an empty `202`.
    /// The original inviter needs `users.invite`. If the invitation offers roles,
    /// the inviter also needs `roles.grant` and a direct grant path for each role.
    /// A bearer token must cover every required permission.
    ///
    /// # Errors
    ///
    /// - `401` for missing or invalid credentials.
    /// - `403` for another inviter, insufficient grants or scopes, or a failed session CSRF check.
    /// - `404` for an invalid ID or a reservation that is no longer live.
    /// - `409` if a requested role disappeared or its reachable powers expanded.
    /// - `422` for submitted fields, after the authority and policy checks.
    /// - `429` for a second resend within a minute.
    #[utoipa::path(
        post, path = "/api/invitations/{invitation}/resend", tag = "Users",
        operation_id = "resendInvitation",
        params(("invitation" = String, Path, description = "Pending account ULID")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 202, description = "Invitation delivery queued"),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission or request forgery check failed"),
            (status = 404, description = "Target not found"),
            (status = 409, description = "Invitation policy has changed"),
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
