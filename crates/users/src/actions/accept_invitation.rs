//! Activating an invited account with its single-use code.

use laravel::db::Transaction;

use crate::{
    HashedAccountPassword,
    invitations::{InvitationAcceptance, token_hash},
    repository::{DatabaseInvitationRepository, InvitationRepository},
};

/// Activates a pending account for a guest who presents the invitation code.
///
/// The activation transaction [locks the original inviter's `users.invite` grant](roles::InvitationGrantPermit::lock).
/// If the invitation offers roles, each still needs a direct grant path from
/// an assigned role with `roles.grant`. The guest needs only the emailed code
/// and a new password, even when the inviter used a bearer token.
#[derive(Debug, Default)]
pub struct AcceptInvitationAction<I = DatabaseInvitationRepository> {
    /// Storage for pending invitations.
    invitations: I,
}

impl<I: InvitationRepository> AcceptInvitationAction<I> {
    /// Locks the invitation and the original inviter's current grants in the caller's transaction.
    /// Assigns the approved roles, verifies the address, sets the password and consumes the code.
    ///
    /// # Errors
    ///
    /// Returns a token field error for an unusable code, lost grant authority
    /// or expanded role powers. Storage errors propagate. The caller must
    /// roll back on any error to discard assignments staged before activation.
    pub async fn execute(
        &self,
        tx: &mut Transaction<'_>,
        token: &str,
        password: HashedAccountPassword,
    ) -> laravel::Result<()> {
        let acceptance = InvitationAcceptance::prepare(tx, token_hash(token)).await?;

        self.invitations.accept(acceptance, &password.0).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, prelude::route, testing::prelude::*};

    use test_accounts::PASSWORD;

    use crate::{
        InviteUsers, IssueInvitationAction,
        http::handlers::invitation_acceptances::InvitationAcceptances,
        repository::MockInvitationRepository,
        testing::{assign_reader, mock_invitations_app, verified_user, with_actor},
    };

    use super::AcceptInvitationAction;

    /// A storage failure during acceptance propagates to the guest.
    #[laravel::test(app = mock_invitations_app)]
    async fn invitation_acceptance_propagates_a_repository_error(app: Application) -> laravel::Result<()> {
        let inviter = verified_user().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        with_actor(&app, &inviter, async |_, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;

            db::transaction(async |tx| {
                <IssueInvitationAction>::default()
                    .execute(&permit, tx, Ok(("Recipient".into(), "recipient@example.test".into())))
                    .await
            })
            .await?;

            Ok(())
        })
        .await?;

        let encrypted = db::table("invitations")
            .value::<String>("encrypted_code")
            .await?
            .ok_or_else(|| laravel::Error::msg("expected the pending invitation"))?;

        let token = laravel::crypt::decrypt_string(&encrypted)?;

        let failure = "Invitation storage unavailable";

        let mut invitations = MockInvitationRepository::new();

        invitations
            .expect_accept()
            .once()
            .return_once(move |_, _| Err(laravel::Error::msg(failure)));

        app.swap(AcceptInvitationAction { invitations });

        app.post(route!(InvitationAcceptances::store::<MockInvitationRepository>)?)
            .json(json!({ "token": token, "password": PASSWORD }))
            .await
            .assert_status(500)
            .assert_json_path("message", failure);

        app.assert_database_has("invitations", json!({ "encrypted_code": encrypted }))
            .await;

        app.assert_database_has(
            "users",
            json!({ "email": "recipient@example.test", "invitation_accepted_at": null }),
        )
        .await;

        Ok(())
    }
}
