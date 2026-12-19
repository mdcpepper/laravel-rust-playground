//! Private code replacement requested by the original inviter.

use laravel::{
    axum::{body::Bytes, http::Uri},
    db,
    prelude::*,
    validation::InvalidInput,
};

use kernel::api_errors::{ApiError, ValidationErrors};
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
        summary = "Resend an invitation code",
        description = "Send an empty request with no query parameters. The new code replaces the previous one \
            and expires at the original 48-hour deadline.\n\n\
            Only the original inviter can resend. You still need `users.invite` and, for any offered roles, \
            `roles.grant` and permission to assign each role.",
        params(("invitation" = String, Path, description = "The `id` returned when you created the invitation")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 202, description = "Email with the replacement code queued for delivery."),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "Different inviter, insufficient permissions or scopes, \
                or failed session CSRF check.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
            (status = 404, description = "The ID is invalid or the invitation is no longer pending.",
                body = ApiError, example = json!(ApiError::NOT_FOUND)),
            (status = 409, description = "An offered role disappeared or now grants more access. \
                Review the roles before issuing a new invitation.",
                body = ApiError, example = json!(ApiError::CONFLICT)),
            (status = 422, description = "Remove the request body and all query parameters.",
                body = ValidationErrors,
                example = json!(ValidationErrors::example("input", "Resending an invitation takes no fields."))),
            (status = 429, description = "One resend per address per minute. `Retry-After` gives the wait in seconds.",
                body = ApiError, example = json!(ApiError::TOO_MANY_REQUESTS)),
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
