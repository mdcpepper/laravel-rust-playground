//! Personal access token issuance and revocation endpoints.
//!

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
    /// Verifies credentials without starting a browser session.
    ///
    /// # Errors
    ///
    /// Returns a credential or scope error, or propagates a storage failure.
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
    /// Requires a CSRF-protected browser session. The new token can exercise
    /// only the owner's current grants that fall within the supplied scopes.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials, `403` for a valid bearer
    /// token or failed CSRF check, and `422` for invalid scopes. Storage failures propagate.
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
    /// Requires a CSRF-protected browser session. Atomically deletes only a
    /// token belonging to that session's account.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials, `403` for a valid bearer
    /// token or failed CSRF check, and `404` for a malformed, missing or foreign
    /// token ID. Storage failures propagate.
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

/// Commits the token before exposing its secret to the client.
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
