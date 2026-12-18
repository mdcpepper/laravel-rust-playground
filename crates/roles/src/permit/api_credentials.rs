//! Credential selection for permission-protected API routes.
//!
//! The presence of an authorization header selects the bearer path before
//! the session middleware runs. Both paths bind the selected account and
//! credential to a fresh [request](RequestScope). Only sessions run the CSRF check.

use std::{future::Future, marker::PhantomData, pin::Pin};

use laravel::{
    auth::Authenticatable,
    config::app::Environment,
    container::Registrar,
    cookie::EncryptCookies,
    http::{Middleware, MiddlewareGroup, Next, Request, Response, header, middleware::PreventRequestForgery},
    session::StartSession,
    str::Ulid,
};
use laravel_http::auth::{AuthCache, Registry, RequestUser};

use super::{CURRENT_REQUEST, Credential, Permission, RequestScope};

/// Starts each request without a principal, including nested requests on the same task.
pub(crate) fn register_request_scope<U: Authenticatable<Id = Ulid>>(app: &mut Registrar) {
    app.middleware().prepend(RequestBoundary::<U>(PhantomData));
}

/// Identifies the account model registered by the host.
struct RequestBoundary<U>(PhantomData<fn() -> U>);

/// A route can select credentials once, for the host's model. Preserve Laravel's
/// test sign-in only when it was present before any route middleware ran.
#[derive(Clone)]
struct IncomingAccount<U>(Option<RequestUser<U>>);

impl<U: Authenticatable<Id = Ulid>> Middleware for RequestBoundary<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let preset = if laravel::config().app.env == Environment::Testing {
            request.extension::<RequestUser<U>>().cloned()
        } else {
            None
        };
        request.extensions_mut().insert(IncomingAccount(preset));
        Ok(CURRENT_REQUEST.scope(None, next.run(request)).await)
    }
}

impl<U: Authenticatable<Id = Ulid>> IncomingAccount<U> {
    /// Resolves the session guard's account without trusting a route-supplied request user.
    ///
    /// # Errors
    ///
    /// Returns 401 for a guest or missing guard and propagates session lookup failures.
    async fn session_user(self, request: &mut Request) -> laravel::Result<U> {
        if let Some(user) = self.0 {
            request.extensions_mut().insert(user);
        } else if request.extension::<RequestUser<U>>().is_some()
            || laravel::resolve::<Registry>().await?.definition::<U>().is_err()
        {
            return Err(laravel::abort(401));
        }

        request.user::<U>().await?.ok_or_else(|| laravel::abort(401))
    }
}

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
/// Register the route in the API group. Use the same account type for
/// the [roles provider](crate::RolesServiceProvider),
/// this middleware and the [actor](crate::ActingUser) or [policy extractor](crate::Authorized).
/// This group already starts the browser session when needed.
///
/// ```no_run
/// use laravel::{auth::Authenticatable, routing::Router, str::Ulid};
/// use roles::{Authorized, ManageRoles, api_credentials};
///
/// fn routes<U: Authenticatable<Id = Ulid>>(route: &mut Router) {
///     route.get("/management-check", async |_: Authorized<U, ManageRoles>| {})
///         .middleware(api_credentials::<U>());
/// }
/// ```
///
/// Without this middleware both extractors return `403` before the handler
/// runs, even if Laravel already resolved an account. On a protected route
/// a guest or invalid credential receives `401`. A verified account without
/// sufficient permission receives `403`.
///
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
        let incoming = request
            .extensions_mut()
            .remove::<IncomingAccount<U>>()
            .ok_or_else(|| laravel::abort(403))?;
        // A guard resolved by earlier middleware may have cached a different account.
        request.extensions_mut().insert(AuthCache::default());

        if !request.headers().contains_key(header::AUTHORIZATION) {
            let user = incoming.session_user(&mut request).await?;
            let scope = RequestScope::verified(request.extensions_mut(), user, Credential::Session);
            return scope.run(PreventRequestForgery::new().handle(request, next)).await;
        }

        let config = laravel::config();
        let provider = config.get::<BearerProvider<U>>().ok_or_else(|| laravel::abort(401))?;
        let secret = request.bearer_token().ok_or_else(|| laravel::abort(401))?;

        let (user, scopes) = (provider.0)(secret.to_owned())
            .await?
            .ok_or_else(|| laravel::abort(401))?;

        RequestUser::insert(request.extensions_mut(), user.clone());
        let scope = RequestScope::verified(request.extensions_mut(), user, Credential::Bearer(scopes));

        Ok(scope.run(next.run(request)).await)
    }
}
