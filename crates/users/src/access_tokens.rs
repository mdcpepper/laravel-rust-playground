//! Personal access tokens for HTTPS clients.
//!
//! From a trusted CLI, POST to `/api/credential-tokens` with JSON such as
//! `{"email":"alex@example.test","password":"your exact password","scopes":["users.list"]}`.
//! This route shares the session sign-in credential check and ten-attempts-per-IP
//! minute allowance. It requires no cookie or CSRF token and creates no browser session.
//! A signed-in browser can POST `{"scopes":["users.list"]}` to `/api/tokens`
//! with its session cookie and CSRF protection. Both return 201 with `id` and
//! `token`. Save the secret from this response. The server stores its digest.
//!
//! Send `Authorization: Bearer <token>` on protected API requests, for example
//! `GET /api/users`. Each action requires both a matching scope and current
//! permission from the owner's roles. A bearer header takes precedence over cookies.
//! Invalid or revoked credentials return 401 and insufficient permissions return 403.
//!
//! To revoke a token, send a CSRF-protected `DELETE /api/tokens/{id}` from the
//! owner's browser session. Success returns 204. An unknown, already revoked or
//! another owner's token returns 404. A bearer credential cannot manage tokens.
//! Failed browser CSRF checks return 419. Invalid credentials or unknown scopes
//! at issuance return 422. Throttled credential attempts return 429.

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
    use laravel::{db::AnyTransaction, str::Ulid};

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
        type Tx = &'static mut AnyTransaction<'static>;
        type Issue = IssueAccessTokenAction;
        type Revoke = RevokeAccessTokenAction;

        assert_rejects_call!(Issue::execute, &'static Issue, Tx, Ulid, Vec<String>);
        assert_rejects_call!(Revoke::execute, &'static Revoke, Tx, Ulid, Ulid);
        assert_rejects_call!(Revoke::execute, &'static Revoke, Tx, TokenOwner, Ulid);
    }
}
