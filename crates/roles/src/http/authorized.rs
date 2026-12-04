//! Handler extraction of an authenticated user and the requested policy proof.

use std::{ops::Deref, sync::Arc};

use laravel::{
    auth::{Authenticatable, Authenticated},
    axum::{extract::FromRequestParts, http::request::Parts},
    str::Ulid,
};

use crate::{ActingUser, Permit, Policy, UserPermissions};

/// The acting user together with the permit declared by the handler.
#[derive(Debug)]
pub struct Authorized<U, P: Policy> {
    /// The user returned by the authentication guard.
    actor: ActingUser<U>,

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
    type Target = ActingUser<U>;

    fn deref(&self) -> &Self::Target {
        &self.actor
    }
}

impl<U, P, S> FromRequestParts<S> for Authorized<U, P>
where
    U: Authenticatable<Id = Ulid>,
    P: Policy,
    P::Input: FromRequestParts<S, Rejection: Into<laravel::Error>>,
    S: Send + Sync,
{
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let actor = ActingUser::<U>::from_request_parts(parts, state).await?;

        let input = P::Input::from_request_parts(parts, state).await.map_err(Into::into)?;

        let permissions = match parts.extensions.get::<Arc<UserPermissions>>() {
            Some(cached) if cached.id == actor.user().auth_id() => Arc::clone(cached),
            _ => {
                let resolved = Arc::new(actor.permissions().await?);

                parts.extensions.insert(Arc::clone(&resolved));

                resolved
            }
        };

        let permit = Permit::<P>::issue(&permissions, input).await?;

        Ok(Self { actor, permit })
    }
}

impl<U: Authenticatable<Id = Ulid>, S: Send + Sync> FromRequestParts<S> for ActingUser<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let Authenticated(user) = Authenticated::<U>::from_request_parts(parts, state).await?;

        Ok(crate::permit::acting_user(user))
    }
}

#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use crate::{
        GrantRoles, RolesService,
        repository::MockRolesRepository,
        testing::{TestAccount, roles_app},
    };

    /// Multiple permit extractors for one signed-in account share its permission lookup.
    #[laravel::test(app = roles_app)]
    async fn permit_extractors_share_one_permission_lookup(app: Application) {
        let actor = TestAccount::new();
        let recipient = TestAccount::new();

        let mut repository = MockRolesRepository::new();

        repository
            .expect_account_permissions()
            .with(mockall::predicate::eq(actor.id))
            .once()
            .return_once(|_| Ok(vec![GrantRoles::PERMISSION]));

        app.swap(RolesService::with_repository(repository));

        app.get(format!("/api/grant-checks/{}", recipient.id))
            .acting_as(&actor)
            .await
            .assert_ok();
    }
}
