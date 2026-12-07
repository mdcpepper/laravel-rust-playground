//! Issuing a pending invitation for an account and its optional role assignments.

use laravel::{db::AnyTransaction, str::Ulid};
use roles::{InvitationRoles, Permission, Permit, Policy, RoleKey, UserPermissions};
use std::future;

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
    /// When the invitation includes roles, pass the permit for those requested assignments.
    /// Field errors are deferred until after authorization.
    ///
    /// ```no_run
    /// # use roles::Authorized;
    /// # use users::{InviteUsers, IssueInvitationAction, User, UserData, UserEmail, UserName};
    /// # async fn invite(inviter: Authorized<User, InviteUsers>, issue: &IssueInvitationAction, tx: &mut laravel::db::AnyTransaction<'_>, name: UserName, email: UserEmail) -> laravel::Result<UserData> {
    /// let (user, _) = issue.execute(inviter.permit(), tx, None, Ok((name, email))).await?;
    /// Ok(user)
    /// # }
    /// ```
    ///
    /// A role grant permit approves a different operation.
    ///
    /// ```compile_fail,E0308
    /// # use roles::{GrantRoles, Permit};
    /// # use users::IssueInvitationAction;
    /// # async fn invite(issue: &IssueInvitationAction, grant: &Permit<GrantRoles>, tx: &mut laravel::db::AnyTransaction<'_>) -> laravel::Result<()> {
    /// issue.execute(grant, tx, None, Ok(("Recipient".into(), "invitee@example.test".into()))).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a denial for lost authority, validation errors for invalid details or roles,
    /// or a storage or encryption error. Propagate the error to the transaction owner
    /// so it can roll back the reservation and any preceding work.
    pub async fn execute(
        &self,
        permit: &Permit<InviteUsers>,
        tx: &mut AnyTransaction<'_>,
        grants: Option<&Permit<InvitationRoles>>,
        details: laravel::Result<(UserName, UserEmail)>,
    ) -> laravel::Result<(UserData, Vec<RoleKey>)> {
        let issue = InvitationIssue::reserve(&self.users, tx, permit, grants, details).await?;

        self.invitations.issue(issue).await
    }
}

/// Authorizes an authenticated account to invite a new user.
///
/// The policy takes `()` because the invitee has no account yet. It checks
/// `users.invite` and retains the signed-in inviter's ID. Supply the name
/// and email to the action, which validates them under the inviter's grant.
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
///         issue.execute(&permit, tx, None, Ok((name, email))).await
///     }).await?;
///
///     Ok(user)
/// }
/// ```
///
/// A handler taking `Authorized<User, InviteUsers>` can pass its borrowed
/// `permit()` directly. On acceptance the action uses the stored inviter
/// ID to check and lock the inviter's current grant again.
#[derive(Debug)]
pub struct InviteUsers;

impl InviteUsers {
    /// The original inviter must hold this permission at issue and again at acceptance.
    pub const PERMISSION: Permission = <Self as Policy>::PERMISSION;
}

impl Policy for InviteUsers {
    const PERMISSION: Permission = Permission::new("users.invite");

    type Input = ();
    type Target = Ulid;

    fn authorize_target(actor: &UserPermissions, (): ()) -> impl Future<Output = laravel::Result<Ulid>> + Send {
        future::ready(Ok(actor.id()))
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, prelude::route, testing::prelude::*};

    use crate::{
        User,
        http::handlers::invitations::Invitations,
        repository::{DatabaseUsersRepository, MockInvitationRepository},
        testing::{assign_reader, mock_invitations_app, with_actor},
    };

    use super::{InviteUsers, IssueInvitationAction};

    /// A rejected replacement insert restores the expired reservation and its queued delivery.
    #[laravel::test(app = mock_invitations_app)]
    async fn a_replacement_write_failure_restores_the_expired_reservation(app: Application) -> laravel::Result<()> {
        let inviter = User::factory().create().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        app.freeze_second();

        with_actor(&app, &inviter, async move |app, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;

            let (original, _) = db::transaction(async |tx| {
                <IssueInvitationAction>::default()
                    .execute(
                        &permit,
                        tx,
                        None,
                        Ok(("Original".into(), "blocked@example.test".into())),
                    )
                    .await
            })
            .await?;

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
                json!({"user_id": original.id, "email": "blocked@example.test"}),
            )
            .await;

            Ok(())
        })
        .await
    }
}
