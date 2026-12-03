//! Admission rules for public account registration.

use laravel::{
    http::{Middleware, Next, header},
    prelude::*,
    rate_limit::{self, Limit},
};

/// Admits up to five guest attempts from one IP in any hour, before body validation.
#[derive(Debug)]
pub(crate) struct LimitGuestRegistrations;

impl Middleware for LimitGuestRegistrations {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.authenticated().await? {
            return Err(laravel::abort(403));
        }

        // Each attempt needs its own hourly slot because the framework refills a bucket continuously.
        let ip = request.ip();

        let mut retry_after = 3600;

        for slot in 0..5 {
            match rate_limit::attempt(&format!("registration:{ip}:{slot}"), Limit::per_hour(1)).await? {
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
