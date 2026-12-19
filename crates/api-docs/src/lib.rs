//! Interactive Stoplight documentation for the workspace JSON API.
//!
//! Open `/api/docs` to browse the API or use `/api/docs/openapi.json` directly.

use std::future::{Ready, ready};

use laravel::{
    axum::response::Html,
    container::{Inject, Registrar},
    foundation::ServiceProvider,
    http::{IntoResponse, Json, Response},
};
use utoipa::{
    OpenApi,
    openapi::{
        self,
        security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme},
    },
};

/// Metadata shared by all operations in the application.
#[derive(OpenApi)]
#[openapi(info(
    title = "Laravel for Rust API",
    description = "Manage accounts, invitations and roles, and find the organisations an account can access. \
        Send JSON request bodies with `Content-Type: application/json`.\n\n\
        **Browser sessions** — Sign in with `POST /api/sessions` and keep the session cookie. \
        Use the cookie alone for tenancy discovery and token management.\n\n\
        **Bearer tokens** — Use `POST /api/credential-tokens` with your email and password or \
        `POST /api/tokens` from a signed-in browser. Each required permission must be available \
        to the account and included in the token's `scopes`.\n\n\
        **Pagination** — Lists return up to 15 items in `data`. Follow `next_page_url` until it is `null`."
))]
struct Api;

impl Api {
    /// Serves the installed packages’ `OpenAPI` document as JSON.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Laravel passes the extracted service by value"
    )]
    fn show(document: Inject<openapi::OpenApi>) -> Ready<Response> {
        ready(Json(&*document).into_response())
    }
}

/// Combines the domain documents and describes the credentials accepted by the host.
pub fn document(session_cookie: &str) -> openapi::OpenApi {
    let mut document = Api::openapi();

    document.merge(users::UsersApi::openapi());
    document.merge(tenancy::TenancyApi::openapi());
    document.merge(roles::RolesApi::openapi());

    let components = document.components.get_or_insert_default();
    let bearer = HttpBuilder::new()
        .scheme(HttpAuthScheme::Bearer)
        .description(Some(
            "Send `Authorization: Bearer <token>`. This header takes precedence over the session cookie, \
             even when the token is invalid.",
        ))
        .build();
    components.add_security_scheme("bearer", SecurityScheme::Http(bearer));

    let cookie = ApiKeyValue::with_description(
        session_cookie,
        "Use the cookie from `POST /api/sessions` and omit `Authorization`. Sign-in and cookie-authenticated \
         writes require a same-origin request or a CSRF token.",
    );

    components.add_security_scheme("session", SecurityScheme::ApiKey(ApiKey::Cookie(cookie)));

    document
}

/// Registers the public API reference and its machine-readable description.
#[derive(Debug)]
pub struct ApiDocsServiceProvider;

impl ServiceProvider for ApiDocsServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(document(&app.config().session.cookie));

        app.routing().api(|route| {
            route.get("/docs", Docs::show);
            route.get("/docs/openapi.json", Api::show);
        });
    }
}

/// Interactive API reference.
struct Docs;

impl Docs {
    /// Renders Stoplight Elements with the same-origin `OpenAPI` document.
    fn show() -> Ready<Html<&'static str>> {
        ready(Html(include_str!("docs.html")))
    }
}
