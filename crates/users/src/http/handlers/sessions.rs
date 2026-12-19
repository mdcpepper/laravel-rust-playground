//! Session creation through the account guard.

use laravel::{auth::Auth, prelude::*};

use kernel::api_errors::{ApiError, ValidationErrors};

use crate::{AccountPassword, User, UserEmail};

/// Credentials submitted to start a session.
#[laravel::input]
#[derive(utoipa::ToSchema, Debug)]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
#[schema(description = "Use the account email and exact password, including any leading or trailing spaces.")]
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
    summary = "Sign in with a browser",
    description = "Send a same-origin request or include the session's CSRF token. \
        You can sign in after registration or after accepting an invitation.\n\n\
        Keep the returned session cookie and omit the `Authorization` header on subsequent requests.",
    request_body(
        content = Credentials,
        example = json!({"email": "alex@example.com", "password": "an example password"})
    ),
    responses(
        (status = 204, description = "The response sets the session cookie and has no body."),
        (status = 403, description = "You are already signed in or the CSRF check failed.",
            body = ApiError, example = json!(ApiError::FORBIDDEN)),
        (status = 422, description = "Check the submitted fields. Invalid credentials and pending invitations \
            produce the same `email` error.",
            body = ValidationErrors,
            example = json!(ValidationErrors::example("email", "These credentials do not match our records."))),
        (status = 429, description = "Sign-in and `POST /api/credential-tokens` share a limit of 10 attempts \
            per IP per minute. `Retry-After` gives the wait in seconds.",
            body = ApiError, example = json!(ApiError::TOO_MANY_REQUESTS)),
    )
)]
pub async fn store(auth: Auth<User>, Valid(input): Valid<Credentials>) -> laravel::Result<StatusCode> {
    User::sign_in(&auth, input.email.as_str(), input.password).await?;

    Ok(StatusCode::NO_CONTENT)
}
