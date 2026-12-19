//! Handler extraction of an authenticated user and the requested policy proof.

use std::{future::ready, ops::Deref};

use laravel::{
    auth::Authenticatable,
    axum::{extract::FromRequestParts, http::request::Parts},
    str::Ulid,
};

use crate::repository::{DatabaseRolesRepository, RolesRepository};

use super::{Actor, Permit, Policy, VerifiedAccount};

/// Extracts the verified account and a [permit](Permit) for the handler's policy.
///
/// In a handler parameter, `Authorized<User, P>` uses the account verified by
/// [`api_credentials`](crate::api_credentials()) and runs policy `P` before calling the
/// handler. If the middleware is missing or the account type differs, the
/// extractor returns `403` before reading the policy input. Pass
/// `actor.permit()` to the action to borrow the approved decision.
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
/// Multiple `Authorized` parameters share one permission lookup for the
/// verified account and credential. Each policy checks its own input.
/// Explicit calls to `ActingUser::permit` and transaction checks reload
/// grants and apply the same credential limits.
///
/// Each request needs a fresh decision. Even a second request by Alice
/// with the same token cannot reuse her earlier actor, snapshot or permit.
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

        let permit = Permit::<P>::issue(&actor.scope, actor.snapshot().await?, input).await?;

        Ok(Self { actor, permit })
    }
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository, S: Send + Sync> FromRequestParts<S> for Actor<U, R> {
    type Rejection = laravel::Error;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = laravel::Result<Self>> + Send {
        let account = parts
            .extensions
            .get::<VerifiedAccount<U>>()
            .ok_or_else(|| laravel::abort(403));

        ready(account.and_then(Self::new))
    }
}

#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use crate::{
        ActingUser, GrantRoles,
        permit::{Credential, ResolvePermissionsAction},
        repository::MockRolesRepository,
        testing::{OtherAccount, TestAccount, management_account, mock_roles_app, roles_app},
    };

    /// Logging a verified actor should identify the account without exposing its bearer scopes.
    #[laravel::test]
    async fn actor_debug_only_reports_the_verified_id() -> laravel::Result<()> {
        let account = TestAccount::default();
        let id = account.id;
        let credential = Credential::Bearer(vec![GrantRoles::PERMISSION]);

        ActingUser::with_credential(account, credential, async |actor| {
            assert_eq!(format!("{actor:?}"), format!("Actor {{ id: {id:?}, .. }}"));

            Ok(())
        })
        .await
    }

    /// A host using only Laravel's test sign-in still rejects anonymous requests as guests.
    #[laravel::test(app = roles_app)]
    async fn guests_without_a_session_guard_receive_unauthorized(app: Application) {
        app.get("/api/permissions").await.assert_unauthorized();
        app.get("/api/preset-actor").await.assert_unauthorized();
    }

    /// Neither a replacement user nor a different guard identity type can redirect a permit.
    #[laravel::test(app = roles_app)]
    async fn permits_stay_with_the_verified_account_and_model(app: Application) -> laravel::Result<()> {
        let manager = management_account().await?;

        app.get("/api/selected-actor")
            .acting_as(&manager)
            .await
            .assert_ok()
            .assert_exact_json(json!([manager.id, manager.id]));

        let other = OtherAccount {
            id: manager.id,
            password: None,
            remember_token: None,
        };

        app.get("/api/other-credentials")
            .acting_as(&manager)
            .acting_as(&other)
            .await
            .assert_forbidden();

        app.get("/api/other-model")
            .acting_as(&manager)
            .acting_as(&other)
            .await
            .assert_forbidden();

        Ok(())
    }

    /// Resolving a framework account alone cannot authorize a handler or expose input errors.
    #[laravel::test(app = roles_app)]
    async fn extractors_require_credential_middleware(app: Application) -> laravel::Result<()> {
        let manager = management_account().await?;

        app.get("/api/unverified-actor")
            .acting_as(&manager)
            .await
            .assert_forbidden()
            .assert_json_missing(manager.id);

        let role = json!({"key": "operators", "name": "Operators", "permissions": []});

        for body in [json!({}), role.clone()] {
            app.post("/api/unverified-roles")
                .acting_as(&manager)
                .json(body)
                .await
                .assert_forbidden()
                .assert_json_missing_path("errors");
        }

        app.assert_database_missing("roles", json!({"key": "operators"})).await;

        app.post("/api/roles")
            .acting_as(&manager)
            .json(role)
            .await
            .assert_created();

        app.assert_database_has("roles", json!({"key": "operators"})).await;

        Ok(())
    }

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
