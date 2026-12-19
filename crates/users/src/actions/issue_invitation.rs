//! Issuing a pending invitation for an account and its optional role assignments.

use std::{collections::BTreeSet, future};

use kernel::UserId;
use laravel::db::Transaction;

use roles::{
    And, GrantRoles, InvitationPermission, InvitationRoles, Permission, PermissionKey, Permit, Policy, RoleKey,
    UserPermissions,
};

use crate::{
    UserData, UserEmail, UserName,
    repository::{
        DatabaseInvitationRepository, DatabaseUsersRepository, InvitationIssue, InvitationRepository, UsersRepository,
    },
};

/// Issues invitations through the selected account and invitation repositories.
#[derive(Debug, Default)]
pub struct IssueInvitationAction<R = DatabaseUsersRepository, I = DatabaseInvitationRepository> {
    /// Reserves the pending account.
    users: R,

    /// Persists the invitation and its delivery.
    invitations: I,
}

impl<R: UsersRepository, I: InvitationRepository> IssueInvitationAction<R, I> {
    /// Locks the inviter's grant, reserves the pending account and queues delivery in the caller's transaction.
    /// Pass a [`Permit<InviteUsers>`](InviteUsers) for a plain invitation or a
    /// [`Permit<InviteWithRoles>`](InviteWithRoles) issued for the exact roles to offer.
    /// Field errors are deferred until after authorization.
    ///
    /// ```no_run
    /// # use roles::Authorized;
    /// # use users::{InviteUsers, IssueInvitationAction, User, UserData, UserEmail, UserName};
    /// # async fn invite(inviter: Authorized<User, InviteUsers>, issue: &IssueInvitationAction, tx: &mut laravel::db::Transaction<'_>, name: UserName, email: UserEmail) -> laravel::Result<UserData> {
    /// let (user, _) = issue.execute(inviter.permit(), tx, Ok((name, email))).await?;
    ///
    /// Ok(user)
    /// # }
    /// ```
    ///
    /// A downstream policy with the same permission still cannot issue an invitation.
    ///
    /// ```compile_fail,E0277
    /// # use laravel::str::Ulid;
    /// # use roles::{Permit, Policy, UserPermissions};
    /// # use users::{InviteUsers, IssueInvitationAction};
    /// struct OtherPolicy;
    /// impl Policy for OtherPolicy {
    ///     type Requires = InviteUsers;
    ///     type Input = ();
    ///     type Target = Ulid;
    ///
    ///     async fn authorize_target(actor: &UserPermissions, (): ()) -> laravel::Result<Ulid> {
    ///         Ok(actor.id())
    ///     }
    /// }
    /// # async fn invite(issue: &IssueInvitationAction, permit: &Permit<OtherPolicy>, tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    /// issue.execute(permit, tx, Ok(("Recipient".into(), "invitee@example.test".into()))).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Only the `users` crate can implement the policy bound.
    ///
    /// ```compile_fail,E0432
    /// use users::InvitationPolicy;
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a denial for lost authority, validation errors for invalid details or roles,
    /// or a storage or encryption error. Propagate the error to the transaction owner
    /// so it can roll back the reservation and any preceding work.
    pub async fn execute<P: InvitationPolicy>(
        &self,
        permit: &Permit<P>,
        tx: &mut Transaction<'_>,
        details: laravel::Result<(UserName, UserEmail)>,
    ) -> laravel::Result<(UserData, Vec<RoleKey>)> {
        let issue = InvitationIssue::reserve(&self.users, tx, permit, details).await?;

        self.invitations.issue(issue).await
    }
}

/// Declared `pub` because [`IssueInvitationAction::execute`] uses this bound in its public signature.
/// `pub(crate)` would trigger `private_bounds`. The private module keeps downstream crates from implementing it.
pub trait InvitationPolicy: Policy {
    /// Locks the inviter's grants and returns the inviter and any approved role powers.
    ///
    /// # Errors
    ///
    /// Returns an authorization denial, a role validation error, or a storage failure.
    fn approve(
        permit: &Permit<Self>,
        tx: &mut Transaction<'_>,
    ) -> impl Future<Output = laravel::Result<(UserId, Option<InvitationRoles>)>> + Send;
}

/// Authorizes an authenticated account to invite a new user.
///
/// The policy takes `()` because the invitee has no account yet. It checks
/// `users.invite` and retains the inviter's ID from the verified session or
/// bearer token. Supply the name and email to the action, which validates
/// them under the inviter's grant.
///
/// ```no_run
/// use roles::ActingUser;
/// use users::{InviteUsers, IssueInvitationAction, User, UserData, UserEmail, UserName};
///
/// async fn invite(
///     actor: &ActingUser<User>,
///     issue: &IssueInvitationAction,
///     name: UserName,
///     email: UserEmail,
/// ) -> laravel::Result<UserData> {
///     let permit = actor.permit::<InviteUsers>(()).await?;
///
///     let (user, _) = laravel::db::transaction(async |tx| {
///         issue.execute(&permit, tx, Ok((name, email))).await
///     }).await?;
///
///     Ok(user)
/// }
/// ```
///
/// A handler protected by [`api_credentials`](roles::api_credentials()) can
/// take `Authorized<User, InviteUsers>` and pass its borrowed `permit()`
/// directly. Acceptance runs in a separate request and uses the stored
/// inviter ID to check and lock the inviter's current grant again.
#[derive(Debug)]
pub struct InviteUsers;

impl InviteUsers {
    /// The original inviter must hold this permission at issue and again at acceptance.
    pub const PERMISSION: Permission = <Self as PermissionKey>::PERMISSION;
}

impl PermissionKey for InviteUsers {
    const PERMISSION: Permission = InvitationPermission::PERMISSION;
}

impl Policy for InviteUsers {
    type Requires = Self;

    type Input = ();
    type Target = UserId;

    fn authorize_target(actor: &UserPermissions, (): ()) -> impl Future<Output = laravel::Result<UserId>> + Send {
        future::ready(Ok(actor.id().into()))
    }
}

impl InvitationPolicy for InviteUsers {
    async fn approve(
        permit: &Permit<Self>,
        tx: &mut Transaction<'_>,
    ) -> laravel::Result<(UserId, Option<InvitationRoles>)> {
        Ok((*permit.lock_in(tx).await?, None))
    }
}

/// Requires both `users.invite` and `roles.grant` and binds the requested roles to the inviter.
/// A bearer token must cover both permissions. Each requested role also needs
/// a direct grant rule on an assigned role that supplies `roles.grant`.
///
/// ```no_run
/// # use roles::{ActingUser, RoleKey};
/// # use users::{InviteWithRoles, IssueInvitationAction, User, UserName, UserEmail};
/// # async fn invite(actor: &ActingUser<User>, issue: &IssueInvitationAction, name: UserName, email: UserEmail) -> laravel::Result<()> {
/// let permit = actor.permit::<InviteWithRoles>(vec![RoleKey::new("reviewer")]).await?;
/// laravel::db::transaction(async |tx| issue.execute(&permit, tx, Ok((name, email))).await).await?;
/// # Ok(())
/// # }
/// ```
///
/// The action stages the roles from this permit in the reservation transaction.
///
/// ```no_run
/// # use laravel::db::Transaction;
/// # use roles::{InvitationRoles, Permit};
/// # use users::InviteWithRoles;
/// # async fn stage(tx: &mut Transaction<'_>, permit: &Permit<InviteWithRoles>) -> laravel::Result<()> {
/// let (inviter, roles) = InvitationRoles::approve(tx, permit).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct InviteWithRoles;

impl Policy for InviteWithRoles {
    type Requires = And<InvitationPermission, GrantRoles>;
    type Input = Vec<RoleKey>;
    type Target = BTreeSet<RoleKey>;

    fn authorize_target(
        _: &UserPermissions,
        keys: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send {
        future::ready(Ok(keys.into_iter().collect()))
    }
}

impl InvitationPolicy for InviteWithRoles {
    async fn approve(
        permit: &Permit<Self>,
        tx: &mut Transaction<'_>,
    ) -> laravel::Result<(UserId, Option<InvitationRoles>)> {
        let (inviter, roles) = InvitationRoles::approve(tx, permit).await?;

        Ok((inviter.into(), Some(roles)))
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, prelude::route, testing::prelude::*};

    use roles::{GrantRoles, RoleKey};

    use crate::{
        http::handlers::invitations::Invitations,
        repository::{DatabaseUsersRepository, MockInvitationRepository},
        testing::{assign_reader, mock_invitations_app, users_app, verified_user, with_actor},
    };

    use super::{InviteUsers, InviteWithRoles, IssueInvitationAction};

    /// A previously issued role invitation still requires both permissions when reserving the account.
    #[laravel::test(app = users_app)]
    async fn role_invitations_recheck_both_grants_before_creating_an_account(app: Application) -> laravel::Result<()> {
        let inviter = verified_user().await?;

        assign_reader(&inviter).await?;

        let required = [InviteUsers::PERMISSION, GrantRoles::PERMISSION];

        for key in required {
            db::table("role_permissions")
                .insert(db::values! { role: "reader", permission: key.key() })
                .await?;
        }

        db::table("role_grant_rules")
            .insert(db::values! { source: "reader", target: "reader" })
            .await?;

        with_actor(&app, &inviter, async move |app, actor| {
            let issue = app.resolve::<IssueInvitationAction>().await;
            let permit = actor.permit::<InviteWithRoles>(vec![RoleKey::new("reader")]).await?;

            for key in required {
                db::table("role_permissions")
                    .filter(db::col("role").eq("reader"))
                    .filter(db::col("permission").eq(key.key()))
                    .delete()
                    .await?;

                let result = db::transaction(async |tx| {
                    issue
                        .execute(&permit, tx, Ok(("Invitee".into(), "invitee@example.test".into())))
                        .await
                })
                .await;

                assert_eq!(result.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

                app.assert_database_count("users", 1).await;
                app.assert_database_empty("invitations").await;

                db::table("role_permissions")
                    .insert(db::values! { role: "reader", permission: key.key() })
                    .await?;
            }

            Ok(())
        })
        .await
    }

    /// A rejected replacement insert restores the expired reservation and its queued delivery.
    #[laravel::test(app = mock_invitations_app)]
    async fn a_replacement_write_failure_restores_the_expired_reservation(app: Application) -> laravel::Result<()> {
        let inviter = verified_user().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        app.freeze_second();

        with_actor(&app, &inviter, async move |app, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;

            let (original, _) = db::transaction(async |tx| {
                <IssueInvitationAction>::default()
                    .execute(&permit, tx, Ok(("Original".into(), "blocked@example.test".into())))
                    .await
            })
            .await?;

            let deliver_at = laravel::now().timestamp();

            let queued_code = db::table("invitations")
                .value::<String>("encrypted_code")
                .await?
                .ok_or_else(|| laravel::Error::msg("expected a queued invitation code"))?;

            app.travel(48.hours());

            let failure = "Invitation storage unavailable";

            let mut invitations = MockInvitationRepository::new();

            invitations
                .expect_issue()
                .once()
                .return_once(move |_| Err(laravel::Error::msg(failure)));

            app.swap(IssueInvitationAction {
                users: DatabaseUsersRepository,
                invitations,
            });

            app.post(route!(
                Invitations::store::<DatabaseUsersRepository, MockInvitationRepository>
            )?)
            .acting_as(actor.user())
            .json(json!({ "name": "Blocked", "email": "blocked@example.test" }))
            .await
            .assert_status(500)
            .assert_json_path("message", failure);

            app.assert_database_count("users", 2).await;

            app.assert_database_has("users", json!({"id": original.id, "name": "Original"}))
                .await;

            app.assert_database_count("user_roles", 1).await;
            app.assert_database_count("invitations", 1).await;

            app.assert_database_has(
                "invitations",
                json!({"user_id": original.id, "email": "blocked@example.test", "encrypted_code": queued_code}),
            )
            .await;

            assert_eq!(
                db::table("invitations")
                    .value::<laravel::time::Timestamp>("deliver_at")
                    .await?,
                Some(deliver_at)
            );

            Ok(())
        })
        .await
    }
}
