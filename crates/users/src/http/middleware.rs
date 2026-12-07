//! Per-IP attempt limits for guest account endpoints.

use laravel::{
    http::{Middleware, Next, header},
    prelude::*,
    rate_limit::{self, Limit},
};

/// Rejects signed-in callers and limits attempts before validating the request body.
///
/// Each guest attempt occupies one slot for the full window, even on a field
/// error. When all slots are in use, `Retry-After` gives the seconds until
/// the first slot opens, rounded up. Each endpoint has its own slots per IP.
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
