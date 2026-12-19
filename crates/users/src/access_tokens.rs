//! Personal access tokens for HTTPS clients.
//!
//! From a trusted CLI, POST to `/api/credential-tokens` with JSON such as
//! `{"email":"alex@example.test","password":"your exact password","scopes":["users.list"]}`.
//! This route and session sign-in use the same credential check and share
//! a limit of ten attempts per IP per minute. CLI issuance requires no
//! cookie or CSRF token and creates no browser session.
//! A signed-in browser can POST `{"scopes":["users.list"]}` to `/api/tokens`
//! with its session cookie and CSRF protection. Both routes return `201` with
//! `Cache-Control: no-store` and a body containing `id` and `token`. Save the
//! secret now. The server stores only its digest, alongside the owner and
//! a set of distinct scopes. A failed write leaves no token or scopes behind.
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
//!
//! # Proof of ownership
//!
//! Both the action and the repository require a [`TokenOwner`] for issuance
//! and a [`SessionTokenOwner`] for revocation. Password verification supplies
//! only the issuance proof. A browser session can authorize either operation
//! after a separate CSRF check. Bearer lookup supplies neither proof.
//! The repository reads the account ID from the proof when binding the SQL
//! parameters. The token ID is a separate argument to each write.

use kernel::AccessTokenId;
use laravel::db;
use sha2::{Digest, Sha256};

use roles::BearerLookup;

pub use crate::{http::middleware::SessionTokenOwner, repository::authentication::TokenOwner};

use crate::{User, actions::AuthenticateAccessTokenAction, repository::AccessTokenRepository};

/// A creation result carrying the plaintext secret back to the issuing client.
pub(crate) struct IssuedToken {
    /// Identifier for revocation.
    pub(crate) id: AccessTokenId,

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

/// Checks that actions and storage accept only the intended owner proofs.
#[cfg(test)]
mod tests {
    use kernel::{AccessTokenId, UserId};
    use laravel::db::Transaction;

    use crate::{
        actions::{IssueAccessTokenAction, RevokeAccessTokenAction},
        repository::{AccessTokenRepository, DatabaseAccessTokenRepository as Repository},
    };

    use super::{SessionTokenOwner, TokenOwner};

    /// A transaction borrow for checking method signatures without opening a connection.
    type Tx = &'static mut Transaction<'static>;

    /// Checks the function item itself, even though the methods are crate-private.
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
        type Issue = IssueAccessTokenAction;
        type Revoke = RevokeAccessTokenAction;

        let _: fn(&'static Issue, Tx, TokenOwner, Vec<String>) -> _ = Issue::execute;
        assert_rejects_call!(Issue::execute, &'static Issue, Tx, UserId, Vec<String>);

        let _: fn(&'static Revoke, Tx, SessionTokenOwner, AccessTokenId) -> _ = Revoke::execute;
        assert_rejects_call!(Revoke::execute, &'static Revoke, Tx, UserId, AccessTokenId);
        assert_rejects_call!(Revoke::execute, &'static Revoke, Tx, TokenOwner, AccessTokenId);
    }

    /// The token insert takes an authenticated owner alongside the generated token ID.
    #[test]
    fn token_creation_requires_an_authenticated_owner() {
        type Digest = &'static [u8];
        type Scopes = &'static [String];

        let _: fn(&'static Repository, Tx, AccessTokenId, TokenOwner, Digest, Scopes) -> _ = Repository::create;

        assert_rejects_call!(
            Repository::create,
            &'static Repository,
            Tx,
            AccessTokenId,
            UserId,
            Digest,
            Scopes
        );
    }

    /// Only a session owner can delete a token, even when calling storage directly.
    #[test]
    fn token_revocation_requires_a_session_owner() {
        let _: fn(&'static Repository, Tx, SessionTokenOwner, AccessTokenId) -> _ = Repository::revoke;

        assert_rejects_call!(Repository::revoke, &'static Repository, Tx, UserId, AccessTokenId);
        assert_rejects_call!(Repository::revoke, &'static Repository, Tx, TokenOwner, AccessTokenId);
    }
}
