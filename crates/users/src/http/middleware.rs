//! Per-IP guest attempt limits and browser-only authentication for token management.

use std::marker::PhantomData;

use laravel::{
    auth::Authenticatable,
    http::{Middleware, Next, header},
    prelude::*,
    rate_limit::{self, Limit},
    str,
};

use crate::{User, access_tokens, repository::AccessTokenRepository};

/// Rejects signed-in callers and limits attempts before validating the request body.
///
/// Each guest attempt occupies one slot for the full window, even on a field
/// error. When all slots are in use, `Retry-After` gives the seconds until
/// the first slot opens, rounded up. Slots are per bucket and IP. Session
/// sign-in and password-based token issuance share the sign-in bucket.
#[derive(Debug)]
pub(crate) struct GuestAttemptLimit {
    /// Namespace for this endpoint's counters.
    bucket: &'static str,

    /// Number of independent attempts in the window.
    attempts: u8,

    /// Time before a used attempt becomes available again.
    slot: Limit,
}

impl GuestAttemptLimit {
    /// Ten sign-in attempts per IP per minute.
    pub(crate) const SIGN_IN: Self = Self {
        bucket: "sign-in",
        attempts: 10,
        slot: Limit::per_minute(1),
    };

    /// Five registration attempts per IP per hour.
    pub(crate) const REGISTRATION: Self = Self {
        bucket: "registration",
        attempts: 5,
        slot: Limit::per_hour(1),
    };

    /// Ten invitation acceptance attempts per IP per minute.
    pub(crate) const INVITATION_ACCEPTANCE: Self = Self {
        bucket: "invitation-acceptance",
        attempts: 10,
        slot: Limit::per_minute(1),
    };
}

impl Middleware for GuestAttemptLimit {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.authenticated().await? {
            return Err(laravel::abort(403));
        }

        // Each attempt needs its own slot because the framework refills a bucket continuously.
        let ip = request.ip();

        let mut retry_after = u128::MAX;

        for slot in 0..self.attempts {
            match rate_limit::attempt(&format!("{}:{ip}:{slot}", self.bucket), self.slot).await? {
                Ok(_) => return Ok(next.run(request).await),
                Err(limit) => {
                    let seconds = limit.retry_after().as_nanos().div_ceil(1_000_000_000);

                    retry_after = retry_after.min(seconds);
                }
            }
        }

        Err(laravel::abort(429).with_header(header::RETRY_AFTER, retry_after.to_string()))
    }
}

/// Proof of browser session authentication for token management.
///
/// Browser token routes check CSRF separately. For revocation, the action
/// passes this proof and the requested token ID to storage. PostgreSQL
/// deletes a token only when both the account ID and token ID match.
///
/// An account ID alone cannot authorize revocation.
///
/// ```compile_fail,E0277
/// # use laravel::str::Ulid;
/// # use users::access_tokens::SessionTokenOwner;
/// fn revoke_owner(id: Ulid) -> SessionTokenOwner { id.into() }
/// ```
///
/// A session proof can become a [token issuance proof](crate::access_tokens::TokenOwner).
/// The reverse conversion would let a password check authorize revocation.
///
/// ```compile_fail,E0277
/// # use users::access_tokens::{TokenOwner, SessionTokenOwner};
/// fn revoke_owner(password: TokenOwner) -> SessionTokenOwner { password.into() }
/// ```
#[derive(Clone, Debug)]
pub struct SessionTokenOwner(str::Ulid);

impl SessionTokenOwner {
    /// Account whose session authorized token management.
    pub(crate) fn id(&self) -> str::Ulid {
        self.0
    }
}

/// Installs a [session proof](SessionTokenOwner) before CSRF or input validation.
///
/// An `Authorization` header takes precedence over cookies. The bearer
/// lookup distinguishes invalid credentials from a valid token that cannot
/// manage credentials. Neither outcome creates a session proof.
///
/// # Errors
///
/// Returns 401 for missing or invalid credentials and 403 for a valid
/// bearer token. Session and bearer lookup errors propagate.
#[derive(Debug)]
pub(crate) struct SessionOnly<R>(PhantomData<R>);

impl<R> Default for SessionOnly<R> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<R: AccessTokenRepository> Middleware for SessionOnly<R> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if request.headers().contains_key(header::AUTHORIZATION) {
            let token = request.bearer_token().ok_or_else(|| laravel::abort(401))?;

            if access_tokens::lookup::<R>(token.to_owned()).await?.is_some() {
                return Err(laravel::abort(403));
            }

            return Err(laravel::abort(401));
        }

        let user = request.user::<User>().await?.ok_or_else(|| laravel::abort(401))?;

        request.extensions_mut().insert(SessionTokenOwner(user.auth_id()));

        Ok(next.run(request).await)
    }
}
