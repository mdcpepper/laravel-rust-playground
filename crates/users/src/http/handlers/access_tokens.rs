//! Personal access token issuance and revocation endpoints.
//!
//! Password verification and browser authentication both supply a
//! [`TokenOwner`] for issuance. Revocation keeps the [`SessionTokenOwner`]
//! separate from the token ID parsed from the route. In each case the
//! action passes the proof through to the database write.

use laravel::{axum::Extension, db, http::header, prelude::*};

use roles::KeyArray;

use crate::{
    AccountPassword, UserEmail,
    access_tokens::{SessionTokenOwner, TokenOwner},
    actions::{IssueAccessTokenAction, RevokeAccessTokenAction},
    http::resources::CreatedToken,
    repository::AccessTokenRepository,
};

/// Fields supplied by a browser session.
#[laravel::input]
#[derive(utoipa::ToSchema, Debug)]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenScopes {
    /// Explicit set of requested permission keys.
    #[validate(present, KeyArray)]
    scopes: Vec<String>,
}

/// Credentials and requested permissions supplied by a trusted CLI.
#[laravel::input]
#[derive(utoipa::ToSchema, Debug)]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialInput {
    /// Address used to find the active account.
    email: UserEmail,

    /// Password with significant surrounding whitespace.
    #[schema(value_type = String, format = Password, write_only)]
    password: AccountPassword,

    /// Explicit set of requested permission keys.
    #[validate(present, KeyArray)]
    scopes: Vec<String>,
}

/// Browserless issuance with account credentials.
pub(crate) struct CredentialTokens;

#[api_docs_macros::documented(credential)]
impl CredentialTokens {
    /// Issue a token with account credentials.
    ///
    /// Send `email`, `password` and an array of permission keys in `scopes`
    /// to `POST /api/credential-tokens`. Password verification identifies
    /// the owner without starting a browser session. Repeated keys count
    /// once. An empty array allows no permissions.
    ///
    /// Returns `201` with `Cache-Control: no-store`. Save the `token` secret
    /// from this response and keep the `id` for revocation. The server
    /// stores only the secret's digest.
    ///
    /// # Errors
    ///
    /// Returns `422` for invalid credentials or input and `429` when the
    /// shared sign-in limit is reached. The guest check returns `403` if
    /// the host has already authenticated the request. This route does
    /// not authenticate cookies or bearer headers. A failed write leaves
    /// no token or scope rows.
    #[utoipa::path(
        post, path = "/api/credential-tokens", tag = "Users",
        operation_id = "issueCredentialToken",
        request_body = CredentialInput,
        responses(
            (status = 201, description = "Token issued", body = CreatedToken),
            (status = 403, description = "Caller is already signed in"),
            (status = 422, description = "Invalid input"),
            (status = 429, description = "Too many attempts"),
        )
    )]
    pub(crate) async fn store<R: AccessTokenRepository>(
        issue: Inject<IssueAccessTokenAction<R>>,
        Valid(input): Valid<CredentialInput>,
    ) -> laravel::Result<Response> {
        let owner = TokenOwner::verify_password(input.email.as_str(), input.password).await?;

        created_token(&issue, owner, input.scopes).await
    }
}

/// Owner-managed personal access tokens.
pub(crate) struct PersonalTokens;

#[api_docs_macros::documented(personal)]
impl PersonalTokens {
    /// Issue a token from a browser session.
    ///
    /// `POST /api/tokens` takes the owner from a CSRF-protected browser session.
    /// The body accepts only `scopes`, an array of permission keys. The new
    /// token can exercise only the owner's current grants within those scopes.
    ///
    /// Returns `201` with `Cache-Control: no-store`. Keep the `id` for
    /// revocation. The `token` secret is available only in this response.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials, `403` for a valid bearer
    /// token or failed CSRF check, and `422` for invalid input. A failed
    /// write leaves no token or scope rows.
    #[utoipa::path(
        post, path = "/api/tokens", tag = "Users",
        operation_id = "issuePersonalToken",
        request_body = TokenScopes,
        security(("session" = [])),
        responses(
            (status = 201, description = "Token issued", body = CreatedToken),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Browser session required or request forgery check failed"),
            (status = 422, description = "Invalid input"),
        )
    )]
    pub(crate) async fn store<R: AccessTokenRepository>(
        Extension(owner): Extension<SessionTokenOwner>,
        issue: Inject<IssueAccessTokenAction<R>>,
        Valid(input): Valid<TokenScopes>,
    ) -> laravel::Result<Response> {
        created_token(&issue, owner.into(), input.scopes).await
    }

    /// Revoke a personal access token.
    ///
    /// Call `DELETE /api/tokens/{token}` with the `id` from the creation
    /// response and the owner's CSRF-protected browser session.
    /// Returns `204` after deleting the token and its scopes. Other tokens
    /// and the browser session remain valid.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials, `403` for a valid bearer
    /// token or failed CSRF check, and `404` for a malformed, unknown,
    /// already revoked or foreign token ID. Storage failures propagate.
    #[utoipa::path(
        delete, path = "/api/tokens/{token}", tag = "Users",
        operation_id = "revokePersonalToken",
        params(("token" = String, Path, description = "Personal access token ULID")),
        security(("session" = [])),
        responses(
            (status = 204, description = "No content"),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Browser session required or request forgery check failed"),
            (status = 404, description = "Target not found"),
        )
    )]
    pub(crate) async fn destroy<R: AccessTokenRepository>(
        Extension(owner): Extension<SessionTokenOwner>,
        revoke: Inject<RevokeAccessTokenAction<R>>,
        Params(id): Params<String>,
    ) -> laravel::Result<StatusCode> {
        let id = kernel::parse_ulid(&id).map_err(|_invalid_id| laravel::abort(404))?;

        db::transaction(async |tx| revoke.execute(tx, owner, id).await).await?;

        Ok(StatusCode::NO_CONTENT)
    }
}

/// Commits the token digest and its scopes together before returning
/// the secret in a response marked `Cache-Control: no-store`.
///
/// # Errors
///
/// Propagates scope validation, storage and transaction errors.
async fn created_token<R: AccessTokenRepository>(
    issue: &IssueAccessTokenAction<R>,
    owner: TokenOwner,
    scopes: Vec<String>,
) -> laravel::Result<Response> {
    let token = db::transaction(async |tx| issue.execute(tx, owner, scopes).await).await?;

    Ok(Response::new((StatusCode::CREATED, Json(CreatedToken::from(token))))
        .with_header(header::CACHE_CONTROL, "no-store"))
}
