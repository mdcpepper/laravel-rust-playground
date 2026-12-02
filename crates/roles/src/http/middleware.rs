//! Middleware that loads the signed-in account's roles once per request.

use std::sync::Arc;

use laravel::{
    auth::{Authenticatable, Authenticated},
    axum::{
        extract::Request,
        middleware::{Next, from_fn},
        response::Response,
    },
    container::Inject,
    http::{IntoMiddleware, layer},
    str::Ulid,
};

use crate::{RolesService, permit::request_user};

/// Middleware for routes protected by the configured account model.
pub fn load_user_roles<U: Authenticatable<Id = Ulid>>() -> impl IntoMiddleware {
    layer(from_fn(
        async |Authenticated(user): Authenticated<U>,
               service: Inject<RolesService>,
               mut request: Request,
               next: Next|
               -> laravel::Result<Response> {
            let roles = service.roles(user.auth_id()).await?;

            request.extensions_mut().insert(Arc::new(request_user(user, roles)));

            Ok(next.run(request).await)
        },
    ))
}
