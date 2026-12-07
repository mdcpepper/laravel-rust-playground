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
#[derive(Debug)]
#[validate(authenticated)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenScopes {
    /// Explicit set of requested permission keys.
    #[validate(present, KeyArray)]
    scopes: Vec<String>,
}

/// Credentials and requested permissions supplied by a trusted CLI.
#[laravel::input]
#[derive(Debug)]
#[validate(anyone)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialInput {
    /// Address used to find the active account.
    email: UserEmail,

    /// Password with significant surrounding whitespace.
    password: AccountPassword,

    /// Explicit set of requested permission keys.
    #[validate(present, KeyArray)]
    scopes: Vec<String>,
}

/// Browserless issuance with account credentials.
pub(crate) struct CredentialTokens;

impl CredentialTokens {
    /// Verifies credentials without starting a browser session.
    ///
    /// # Errors
    ///
    /// Returns a credential or scope error, or propagates a storage failure.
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

impl PersonalTokens {
    /// Issues a token limited to the supplied scopes.
    ///
    /// # Errors
    ///
    /// Returns a scope error or propagates a storage failure.
    pub(crate) async fn store<R: AccessTokenRepository>(
        Extension(owner): Extension<SessionTokenOwner>,
        issue: Inject<IssueAccessTokenAction<R>>,
        Valid(input): Valid<TokenScopes>,
    ) -> laravel::Result<Response> {
        created_token(&issue, owner.into(), input.scopes).await
    }

    /// Atomically deletes only a token belonging to the authenticated owner.
    ///
    /// # Errors
    ///
    /// Returns 404 for a malformed, missing or foreign token, or a storage error.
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
