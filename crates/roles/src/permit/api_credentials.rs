//! Credential selection for permission-protected API routes.
//!
//! The presence of an authorization header selects the bearer path before
//! the session middleware runs. A successful lookup replaces any cached
//! account and permission snapshot, then [limits the request](RequestScope::with_scopes)
//! to the returned scopes. Browser requests keep the [outer scope](RequestScope::run).

use std::{future::Future, marker::PhantomData, pin::Pin};

use laravel::{
    auth::Authenticatable,
    cookie::EncryptCookies,
    http::{Middleware, MiddlewareGroup, Next, Request, Response, header, middleware::PreventRequestForgery},
    session::StartSession,
    str::Ulid,
};
use laravel_http::auth::{AuthCache, RequestUser};

use super::{Permission, RequestScope, UserPermissions};

/// Result of looking up a secret against the account package's token store.
pub type BearerLookup<U> = Pin<Box<dyn Future<Output = laravel::Result<Option<(U, Vec<Permission>)>>> + Send>>;

/// Account provider callback for resolving a bearer secret and its allowed permissions.
#[derive(Debug)]
pub struct BearerProvider<U>(pub fn(String) -> BearerLookup<U>);

/// Loads browser cookies and sessions only on requests using browser credentials.
pub fn browser_session() -> MiddlewareGroup {
    MiddlewareGroup::new()
        .with(WithoutAuthorization(EncryptCookies::default()))
        .with(WithoutAuthorization(StartSession))
}

/// Authentication headers select stateless processing even when cookies are present.
#[derive(Debug)]
struct WithoutAuthorization<M>(M);

impl<M: Middleware> Middleware for WithoutAuthorization<M> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.headers().contains_key(header::AUTHORIZATION) {
            return Ok(next.run(request).await);
        }

        self.0.handle(request, next).await
    }
}

/// Protects a route with scoped bearer authentication or a CSRF-protected browser session.
///
/// Register this group for the same account type used by the route's
/// [actor](crate::ActingUser) or [policy extractor](crate::Authorized).
/// A request with an authorization header must present a valid bearer
/// secret, even when it also carries a session cookie. The host supplies
/// the token lookup through [`BearerProvider`]. An empty scope list grants
/// access to no permissions.
pub fn api_credentials<U: Authenticatable<Id = Ulid>>() -> MiddlewareGroup {
    browser_session().with(ApiCredentials::<U>(PhantomData))
}

/// Checks a bearer header before considering the cookie. Cookie writes require CSRF protection.
///
/// # Errors
///
/// Returns 401 for missing or invalid credentials, or propagates a storage or CSRF error.
#[derive(Debug)]
struct ApiCredentials<U>(PhantomData<fn() -> U>);

impl<U: Authenticatable<Id = Ulid>> Middleware for ApiCredentials<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        if !request.headers().contains_key(header::AUTHORIZATION) {
            if !request.authenticated().await? {
                return Err(laravel::abort(401));
            }

            return PreventRequestForgery::new().handle(request, next).await;
        }

        let config = laravel::config();
        let provider = config.get::<BearerProvider<U>>().ok_or_else(|| laravel::abort(401))?;
        let secret = request.bearer_token().ok_or_else(|| laravel::abort(401))?;

        let (user, scopes) = (provider.0)(secret.to_owned())
            .await?
            .ok_or_else(|| laravel::abort(401))?;

        request.extensions_mut().insert(AuthCache::default());

        request.extensions_mut().remove::<std::sync::Arc<UserPermissions>>();
        RequestUser::insert(request.extensions_mut(), user);

        Ok(RequestScope::with_scopes(scopes, next.run(request)).await)
    }
}
