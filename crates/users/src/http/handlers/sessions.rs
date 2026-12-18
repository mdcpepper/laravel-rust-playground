//! Session creation through the account guard.

use laravel::{auth::Auth, prelude::*};

use crate::{AccountPassword, User, UserEmail};

/// Credentials submitted to start a session.
#[laravel::input]
#[derive(utoipa::ToSchema, Debug)]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    /// Email address identifying the account.
    email: UserEmail,

    /// Exact password supplied by the guest.
    #[schema(value_type = String, format = Password, write_only)]
    password: AccountPassword,
}

/// Start a browser session.
///
/// `POST /api/sessions` signs a guest in with an email address and password.
///
/// Send the request from the same origin (`Sec-Fetch-Site: same-origin`) or
/// supply the session's CSRF token in a header. Send only these JSON fields.
///
/// ```json
/// { "email": "Alex@example.com", "password": "a long example password" }
/// ```
///
/// Unverified public registrants and accepted invitees can sign in. The
/// email comparison ignores case and surrounding whitespace.
/// Every password character counts, including spaces at either end.
///
/// Success returns `204` with an empty body. The guard rotates the session ID
/// and sets the session cookie. To use the account's existing permissions,
/// send that cookie without an `Authorization` header. Protected API routes
/// use bearer authentication whenever the header is present. Signing in grants no roles.
///
/// # Errors
///
/// - `403` if already signed in. The caller keeps their original identity.
/// - `403` if the request fails CSRF protection.
/// - `422` for missing or unexpected fields or invalid input. A pending
///   account, unknown address and incorrect password share one `email` error.
/// - `429` after ten guest attempts per IP in one minute. `Retry-After`
///   gives the wait in seconds.
///
/// Lookup, hashing and session storage errors propagate to the host.
#[utoipa::path(
    post, path = "/api/sessions", tag = "Users",
    operation_id = "startSession",
    request_body = Credentials,
    responses(
        (status = 204, description = "No content"),
        (status = 403, description = "Caller is already signed in or request forgery check failed"),
        (status = 422, description = "Invalid input"),
        (status = 429, description = "Too many attempts"),
    )
)]
pub async fn store(auth: Auth<User>, Valid(input): Valid<Credentials>) -> laravel::Result<StatusCode> {
    User::sign_in(&auth, input.email.as_str(), input.password).await?;

    Ok(StatusCode::NO_CONTENT)
}
