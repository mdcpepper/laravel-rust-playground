//! Authenticates a protected request and checks the policy named by its handler.

use std::{ops::Deref, sync::Arc};

use laravel::{
    auth::{Authenticatable, Authenticated},
    axum::{
        extract::{FromRequestParts, Request},
        http::request::Parts,
        middleware::{Next, from_fn},
        response::Response,
    },
    container::Inject,
    http::{IntoMiddleware, layer},
    str::Ulid,
};

use crate::{Permit, Policy, RequestUser, RolesService, authorization::request_user};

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

/// The full request user together with the permit declared by the handler.
#[derive(Debug)]
pub struct Authorized<U, P: Policy> {
    /// Shared identity and roles loaded by middleware.
    actor: Arc<RequestUser<U>>,
    /// Proof for this handler's action and target.
    permit: Permit<P>,
}

impl<U, P: Policy> Authorized<U, P> {
    /// Borrows the policy proof for the service call.
    pub fn permit(&self) -> &Permit<P> {
        &self.permit
    }
}

impl<U, P: Policy> Deref for Authorized<U, P> {
    type Target = RequestUser<U>;
    fn deref(&self) -> &Self::Target {
        &self.actor
    }
}

impl<U, P, S> FromRequestParts<S> for Authorized<U, P>
where
    U: Authenticatable<Id = Ulid>,
    P: Policy,
    RequestUser<U>: AsRef<P::Actor>,
    P::Input: FromRequestParts<S, Rejection: Into<laravel::Error>>,
    S: Send + Sync,
{
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let actor = parts
            .extensions
            .get::<Arc<RequestUser<U>>>()
            .cloned()
            .ok_or_else(|| laravel::Error::msg("Authorized requires load_user_roles for this account model"))?;
        let input = P::Input::from_request_parts(parts, state).await.map_err(Into::into)?;
        let permit = actor.permit::<P>(input).await?;
        Ok(Self { actor, permit })
    }
}

#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use crate::{
        Role,
        testing::{
            fixtures::{TestAccount, roles_app},
            with_roles,
        },
    };

    /// Both declared abilities use the same authenticated account and role lookup.
    #[laravel::test(app = roles_app)]
    async fn handler_permissions_share_one_role_lookup(app: Application) -> laravel::Result<()> {
        let account = TestAccount::create().await?;
        app.swap(with_roles(account.id, vec![Role::Staff, Role::Manager]));
        app.get("/api/staff-directory-reader")
            .acting_as(&account)
            .await
            .assert_ok()
            .assert_exact_json(json!({ "staff": account.id, "reader": account.id, "roles": ["staff", "manager"] }));

        app.swap(with_roles(account.id, vec![Role::Staff]));
        app.get("/api/staff-directory-reader")
            .acting_as(&account)
            .await
            .assert_forbidden();
        Ok(())
    }
}
