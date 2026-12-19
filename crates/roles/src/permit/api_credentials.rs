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

/// Identifies the guard identity type registered by the host.
struct RequestBoundary<U>(PhantomData<fn() -> U>);

/// Each route selects credentials once for the host's guard identity.
/// Preserve Laravel's test sign-in only if it preceded all route middleware.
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

/// A token lookup returns the verified owner and the token's scope keys.
/// Return `Ok(None)` for an invalid or revoked token. An empty vector
/// identifies a valid token with no permissions. Lookup errors propagate.
pub type BearerLookup<U> = Pin<Box<dyn Future<Output = laravel::Result<Option<(U, Vec<Permission>)>>> + Send>>;

/// Account provider callback for resolving a bearer secret and its scopes.
///
/// Register this callback in the host configuration for the same account
/// type as [`api_credentials()`]. The callback authenticates the token.
/// The permit issuer separately checks the owner's current grants.
#[derive(Debug)]
pub struct BearerProvider<U>(pub fn(String) -> BearerLookup<U>);

/// Loads cookies and starts a session only when the `Authorization` header is absent.
///
/// Browser-only routes supply their own authentication and CSRF checks.
/// This group alone cannot authorize a permit. Use [`api_credentials()`]
/// for routes that need an actor or permit.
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
/// the [roles provider](crate::RolesServiceProvider), this middleware and
/// the [actor](crate::ActingUser) or [policy extractor](crate::Authorized).
/// Attach the middleware once, either to the route or to its group.
/// It includes [`browser_session()`], so the route needs no web middleware stack.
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
/// With no `Authorization` header, the session guard verifies the account.
/// Cookie-authenticated writes must pass the CSRF check. In application tests
/// use `with_cookies_from` with the response from the session endpoint.
/// A test host without a session guard can use `acting_as(&user)` when
/// `user` has the registered identity type. A fixture with the same account ID
/// but a different Rust type cannot supply that identity. The route still
/// needs this middleware.
///
/// With an `Authorization` header, the request skips browser session handling.
/// [`BearerProvider`] must verify the bearer secret. The middleware ignores
/// cookies even when the token is invalid or its scope list is empty.
///
/// Missing, invalid or revoked credentials return `401`. Insufficient grants
/// or scopes and failed CSRF checks return `403`. If the route omits this
/// middleware or uses a different account type, both extractors return `403`
/// before the handler runs, even if Laravel already resolved an account.
pub fn api_credentials<U: Authenticatable<Id = Ulid>>() -> MiddlewareGroup {
    browser_session().with(ApiCredentials::<U>(PhantomData))
}

/// Selects bearer authentication whenever an authorization header is present.
/// Session-authenticated writes require CSRF protection.
///
/// # Errors
///
/// Returns 401 for missing or invalid credentials. Returns 403 if the request
/// lacks an [`IncomingAccount`] for this type or another credential check has
/// already consumed it. Storage and CSRF errors propagate.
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
