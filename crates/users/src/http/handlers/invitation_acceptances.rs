//! Guest acceptance of an invitation.

use laravel::{db, prelude::*};

use crate::{AcceptInvitationAction, AccountPassword, repository::InvitationRepository};

/// Credentials supplied by the recipient of the invitation.
#[laravel::input]
#[derive(utoipa::ToSchema)]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Acceptance {
    /// Code delivered to the invited email address.
    token: String,

    /// Initial password chosen by the recipient.
    #[schema(value_type = String, format = Password, write_only, min_length = 15, max_length = 128)]
    password: AccountPassword,
}

/// Invitation acceptance through the injected action.
pub(crate) struct InvitationAcceptances;

#[api_docs_macros::documented(operations)]
impl InvitationAcceptances {
    /// Accept an invitation.
    ///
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
    #[utoipa::path(
        post, path = "/api/invitations/accept", tag = "Users",
        operation_id = "acceptInvitation",
        request_body = Acceptance,
        responses(
            (status = 204, description = "No content"),
            (status = 403, description = "Caller is already signed in"),
            (status = 422, description = "Invalid input"),
            (status = 429, description = "Too many attempts"),
        )
    )]
    pub(crate) async fn store<I: InvitationRepository>(
        accept: Inject<AcceptInvitationAction<I>>,
        Valid(input): Valid<Acceptance>,
    ) -> laravel::Result<StatusCode> {
        let password = input.password.hash().await?;

        db::transaction(async |tx| accept.execute(tx, &input.token, password).await).await?;

        Ok(StatusCode::NO_CONTENT)
    }
}
