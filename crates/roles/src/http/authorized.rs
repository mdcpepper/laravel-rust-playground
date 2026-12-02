//! Handler extraction of an authenticated user and the requested policy proof.

use std::{ops::Deref, sync::Arc};

use laravel::{
    auth::Authenticatable,
    axum::{extract::FromRequestParts, http::request::Parts},
    str::Ulid,
};

use crate::{Permit, Policy, RequestUser};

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
