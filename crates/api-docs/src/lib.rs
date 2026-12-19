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
        security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme},
    },
};

/// Metadata shared by all operations in the application.
#[derive(OpenApi)]
#[openapi(info(
    title = "Laravel for Rust API",
    description = "Accounts, tenancies, invitations, personal access tokens and role management."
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

    /// Combines the domain documents and describes the credentials accepted by the host.
    fn document(session_cookie: &str) -> openapi::OpenApi {
        let mut document = Self::openapi();

        document.merge(users::UsersApi::openapi());
        document.merge(tenancy::TenancyApi::openapi());
        document.merge(roles::RolesApi::openapi());

        let components = document.components.get_or_insert_default();
        components.add_security_scheme("bearer", SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)));

        let cookie = ApiKeyValue::with_description(
            session_cookie,
            "Sign in at POST /api/sessions. Cookie-authenticated writes require a same-origin request or a CSRF token.",
        );

        components.add_security_scheme("session", SecurityScheme::ApiKey(ApiKey::Cookie(cookie)));

        document
    }
}

/// Registers the public API reference and its machine-readable description.
#[derive(Debug)]
pub struct ApiDocsServiceProvider;

impl ServiceProvider for ApiDocsServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.instance(Api::document(&app.config().session.cookie));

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
