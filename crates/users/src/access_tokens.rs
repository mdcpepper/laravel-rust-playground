//! Personal access tokens for HTTPS clients.
//!
//! From a trusted CLI, POST to `/api/credential-tokens` with JSON such as
//! `{"email":"alex@example.test","password":"your exact password","scopes":["users.list"]}`.
//! This route and session sign-in use the same credential check and share
//! a limit of ten attempts per IP per minute. CLI issuance requires no
//! cookie or CSRF token and creates no browser session.
//! A signed-in browser can POST `{"scopes":["users.list"]}` to `/api/tokens`
//! with its session cookie and CSRF protection. Both return `201` with `id` and
//! `token`. Save the secret from this response. The server stores its digest.
//!
//! Send `Authorization: Bearer <token>` on [protected API routes](roles::api_credentials()).
//! An authorization header takes precedence over every cookie. Bearer
//! requests do not start a browser session. Missing, invalid or revoked
//! credentials return `401`, with no fallback to the cookie.
//!
//! For `GET /api/users`, the owner must hold `users.list` and the token
//! must include that scope. Losing the grant blocks the next request even
//! when the token remains valid. An empty `scopes` array allows no permissions.
//! Insufficient grants or scopes return `403`.
//!
//! To revoke a token, send a CSRF-protected `DELETE /api/tokens/{id}` from the
//! owner's browser session. Success returns `204`. An unknown, already revoked or
//! another owner's token returns `404`. Both browser token endpoints reject a
//! valid bearer token with `403`, even alongside the owner's session cookie.
//! Failed browser CSRF checks return `403`. Invalid CLI credentials or unknown
//! scopes at issuance return `422`. Throttled credential attempts return `429`.

use laravel::{db, str::Ulid};
use sha2::{Digest, Sha256};

use roles::BearerLookup;

pub use crate::{http::middleware::SessionTokenOwner, user::TokenOwner};

use crate::{User, actions::AuthenticateAccessTokenAction, repository::AccessTokenRepository};

/// A creation result carrying the plaintext secret back to the issuing client.
pub(crate) struct IssuedToken {
    /// Identifier for revocation.
    pub(crate) id: Ulid,

    /// Random secret whose digest is stored.
    pub(crate) token: String,
}

/// Produces the lookup key for issuance and authentication.
pub(crate) fn token_digest(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

/// Runs bearer authentication through the action selected by the users provider.
pub(crate) fn lookup<R: AccessTokenRepository>(secret: String) -> BearerLookup<User> {
    Box::pin(async move {
        let action = laravel::resolve::<AuthenticateAccessTokenAction<R>>().await?;

        db::transaction(async |tx| action.execute(tx, &secret).await).await
    })
}

#[cfg(test)]
mod tests {
    use laravel::{db::Transaction, str::Ulid};

    use crate::actions::{IssueAccessTokenAction, RevokeAccessTokenAction};

    use super::TokenOwner;

    /// Checks the function item itself, even though the actions are crate-private.
    /// If it accepts these arguments, both marker implementations match and compilation fails.
    macro_rules! assert_rejects_call {
        ($method:path, $($arg:ty),+) => {{
            trait CallCheck<Marker> {
                fn check(&self) {}
            }

            impl<T> CallCheck<()> for T {}
            impl<T, Output> CallCheck<(Output,)> for T where T: FnOnce($($arg),+) -> Output {}

            $method.check();
        }};
    }

    /// Neither action trusts an account ID, and only session owners can revoke tokens.
    #[test]
    fn token_actions_reject_unverified_owners() {
        type Tx = &'static mut Transaction<'static>;
        type Issue = IssueAccessTokenAction;
        type Revoke = RevokeAccessTokenAction;

        assert_rejects_call!(Issue::execute, &'static Issue, Tx, Ulid, Vec<String>);
        assert_rejects_call!(Revoke::execute, &'static Revoke, Tx, Ulid, Ulid);
        assert_rejects_call!(Revoke::execute, &'static Revoke, Tx, TokenOwner, Ulid);
    }
}
