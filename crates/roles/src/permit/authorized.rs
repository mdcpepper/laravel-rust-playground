//! Handler extraction of an authenticated user and the requested policy proof.

use std::{ops::Deref, sync::Arc};

use laravel::{
    auth::{Authenticatable, Authenticated},
    axum::{extract::FromRequestParts, http::request::Parts},
    container::Registrar,
    http::{Next, Request, Response, middleware},
    str::Ulid,
};

use crate::repository::{DatabaseRolesRepository, RolesRepository};

use super::{Actor, Permit, Policy, RequestScope, UserPermissions};

/// Installs the request boundary for the roles provider.
///
/// The provider registers the middleware once during application setup.
/// Each invocation of [`scope_authority`] creates a fresh request identity.
/// Account selection stays with the authentication guard.
pub(crate) fn register_request_scope(app: &mut Registrar) {
    app.middleware().append(scope_authority);
}

/// Keeps authenticated authority within the task polling this request's middleware and handler.
#[middleware]
async fn scope_authority(request: Request, next: Next) -> Response {
    RequestScope::run(next.run(request)).await
}

/// Extracts the signed-in account and a [permit](Permit) for the handler's policy.
///
/// In a handler parameter, `Authorized<User, P>` asks the framework to
/// identify the signed-in user and run policy `P` before calling the
/// handler. Pass `actor.permit()` to the action to borrow that decision.
///
/// For example, the route supplies the recipient to [`GrantRoles`](crate::GrantRoles).
/// The action rechecks the grant in the same transaction that writes the assignment.
///
/// ```no_run
/// use laravel::{auth::Authenticatable, db, str::Ulid};
/// use roles::{Authorized, GrantRoleAction, GrantRoles, RoleGrantData, RoleKey};
///
/// async fn assign<U: Authenticatable<Id = Ulid>>(
///     actor: Authorized<U, GrantRoles>,
///     role: RoleKey,
///     grants: &GrantRoleAction,
/// ) -> laravel::Result<RoleGrantData> {
///     db::transaction(async |tx| grants.execute(actor.permit(), tx, Ok(role.into())).await).await
/// }
/// ```
///
/// Extractors in the same request can reuse the account's permission snapshot.
/// Each policy still checks its own input. A new request resolves permissions
/// anew, even when the session is unchanged.
///
/// Keep that decision with the request that obtained it. Calling
/// `permit::<P>(input)` on an [`ActingUser`](crate::ActingUser) yields an
/// owned permit, which can outlive the request.
/// The action rejects Alice's permit in Ben's request, even while Alice
/// retains permission. Obtain Ben's permit from his authenticated request.
pub type Authorized<U, P> = AuthorizedUser<U, P, DatabaseRolesRepository>;

/// Extracts the actor and policy proof using the selected role store.
#[derive(Debug)]
pub struct AuthorizedUser<U, P: Policy, R> {
    /// The user returned by the authentication guard.
    actor: Actor<U, R>,

    /// Proof for this handler's action and target.
    permit: Permit<P>,
}

impl<U, P: Policy, R> AuthorizedUser<U, P, R> {
    /// Borrows the policy proof for the action call.
    pub fn permit(&self) -> &Permit<P> {
        &self.permit
    }
}

impl<U, P: Policy, R> Deref for AuthorizedUser<U, P, R> {
    type Target = Actor<U, R>;

    fn deref(&self) -> &Self::Target {
        &self.actor
    }
}

impl<U, P, R: RolesRepository, S> FromRequestParts<S> for AuthorizedUser<U, P, R>
where
    U: Authenticatable<Id = Ulid>,
    P: Policy,
    P::Input: FromRequestParts<S, Rejection: Into<laravel::Error>>,
    S: Send + Sync,
{
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let actor = Actor::<U, R>::from_request_parts(parts, state).await?;

        let input = P::Input::from_request_parts(parts, state).await.map_err(Into::into)?;

        let permissions = match parts.extensions.get::<Arc<UserPermissions>>() {
            Some(cached) if cached.id == actor.user().auth_id() => Arc::clone(cached),
            _ => {
                let resolved = Arc::new(actor.permissions().await?);

                parts.extensions.insert(Arc::clone(&resolved));

                resolved
            }
        };

        let permit = Permit::<P>::issue(&actor.scope, &permissions, input).await?;

        Ok(Self { actor, permit })
    }
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository, S: Send + Sync> FromRequestParts<S> for Actor<U, R> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> laravel::Result<Self> {
        let Authenticated(user) = Authenticated::<U>::from_request_parts(parts, state).await?;

        Self::new(user)
    }
}

#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use crate::{
        GrantRoles, ResolvePermissionsAction,
        repository::MockRolesRepository,
        testing::{TestAccount, mock_roles_app},
    };

    /// Multiple permit extractors for one signed-in account share its permission lookup.
    #[laravel::test(app = mock_roles_app)]
    async fn permit_extractors_share_one_permission_lookup(app: Application) {
        let actor = TestAccount::new();
        let recipient = TestAccount::new();

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .withf(move |_, id| *id == actor.id)
            .once()
            .return_once(|_, _| Ok(vec![GrantRoles::PERMISSION]));

        app.swap(ResolvePermissionsAction { repository });

        app.get(format!("/api/grant-checks/{}", recipient.id))
            .acting_as(&actor)
            .await
            .assert_ok();
    }

    /// A cached grant belonging to another account cannot authorize the current actor.
    #[laravel::test(app = mock_roles_app)]
    async fn permit_extractors_discard_another_accounts_permissions(app: Application) {
        let actor = TestAccount::new();

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .withf(move |_, id| *id == actor.id)
            .once()
            .return_once(|_, _| Ok(vec![]));

        app.swap(ResolvePermissionsAction { repository });

        app.get(format!("/api/cached-grant-checks/{}", TestAccount::new().id))
            .acting_as(&actor)
            .await
            .assert_forbidden();
    }

    /// A grant permit requires a recipient inside the 128-bit ULID range.
    #[laravel::test(app = mock_roles_app)]
    async fn grant_permit_rejects_an_overflowing_recipient(app: Application) {
        let actor = TestAccount::new();

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .once()
            .return_once(|_, _| Ok(vec![GrantRoles::PERMISSION]));

        app.swap(ResolvePermissionsAction { repository });

        app.get("/api/grant-checks/80000000000000000000000000")
            .acting_as(&actor)
            .await
            .assert_not_found();
    }
}
