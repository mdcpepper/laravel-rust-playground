//! Application service for user accounts and invitations.

use laravel::{
    db::{self, AnyTransaction},
    hash::PasswordHash,
    model::FillValue,
};

use roles::{Permit, WritePermit};

use crate::{
    AccountPassword, CancelInvitation, NewAccount, ResendInvitation, UserData, UserEmail, UserName,
    invitations::{InvitationAcceptance, token_hash},
    repository::{
        DatabaseInvitationRepository, DatabaseUsersRepository, InvitationRepository, PendingInvitation, UsersRepository,
    },
};

/// Manages user accounts and invitations.
///
/// # Configure session authentication
///
/// The session guard uses a separate, private provider for account lookup
/// and credential updates. The call below asks Rust to use this service as
/// a `UserProvider<User = User>`. It fails the trait bound because the
/// account service only exposes domain operations. Configure the guard
/// through [`configure_session_auth`](crate::configure_session_auth) and
/// inject this service for account registration.
///
/// ```compile_fail,E0277
/// use laravel::auth::UserProvider;
/// use users::{User, UsersService};
///
/// fn session_provider<P: UserProvider<User = User>>() {}
/// session_provider::<UsersService>();
/// ```
pub type UsersService = Service<DatabaseUsersRepository, DatabaseInvitationRepository>;

/// Manages accounts and invitations using the selected repositories.
#[derive(Debug, Default)]
pub struct Service<R, I> {
    /// Storage for user accounts.
    repository: R,

    /// Storage for invitation acceptance and delivery.
    invitations: I,
}

impl<R: UsersRepository, I: InvitationRepository> Service<R, I> {
    /// Registers an unverified account with the guest's chosen password.
    ///
    /// # Errors
    ///
    /// Returns a field error for an invalid password or duplicate email, or a hashing or storage error.
    pub(crate) async fn register(
        &self,
        name: UserName,
        email: UserEmail,
        password: AccountPassword,
    ) -> laravel::Result<UserData> {
        let account = NewAccount {
            name,
            email,
            password: FillValue::<PasswordHash>::fill(password).await?,
        };

        db::transaction(async |tx| self.create_account(tx, account).await).await
    }

    /// Inserts an unverified account in the caller's transaction.
    ///
    /// The caller supplies validated account details and a prepared credential.
    /// An expired reservation is released in the same transaction.
    /// The insert assigns a fresh ULID and grants no roles.
    ///
    /// # Errors
    ///
    /// Returns an `email` validation error for an equivalent address, or a storage error.
    pub async fn create_account(&self, tx: &mut AnyTransaction<'_>, account: NewAccount) -> laravel::Result<UserData> {
        self.repository.create(tx, account).await
    }

    /// Withdraws the approved invitation and releases the original address in one transaction.
    ///
    /// # Errors
    ///
    /// Returns 403 if the actor has lost invitation authority or another inviter owns the
    /// reservation, 404 if it is no longer pending and live, or a storage error.
    pub async fn cancel_invitation(&self, permit: &Permit<CancelInvitation>) -> laravel::Result<()> {
        db::transaction(async |tx| self.invitations.cancel(WritePermit::lock(permit, tx).await?).await).await
    }

    /// Rechecks ownership, grant authority and the original powers before rotating the code.
    /// Pass the result of checking that the caller supplied no fields. Authorization takes precedence.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, 404 for a retired invitation, 409 for changed powers,
    /// 422 for submitted fields or 429 with `Retry-After` in seconds for a second resend
    /// to the same normalized address within a rolling minute.
    /// Storage and encryption errors roll back the replacement and its allowance.
    pub async fn resend_invitation(
        &self,
        permit: &Permit<ResendInvitation>,
        input: laravel::Result<()>,
    ) -> laravel::Result<()> {
        db::transaction(async |tx| {
            let invitation = PendingInvitation::authorize_resend(tx, permit).await?;
            input?;
            self.invitations.resend(invitation).await
        })
        .await
    }

    /// Activates the pending account using the code sent to its original email.
    ///
    /// Locks the original inviter's current `users.invite` grant. After
    /// locking the account and invitation, checks expiry again and requires
    /// the address to match. Each requested assignment requires a current grant path
    /// and reachable powers within the original approval. The assignments, password,
    /// address verification and code consumption commit together.
    ///
    /// # Errors
    ///
    /// Returns a field error for an invalid password or unusable code, or a hashing or storage error.
    pub(crate) async fn accept_invitation(&self, token: &str, password: AccountPassword) -> laravel::Result<()> {
        let password = FillValue::<PasswordHash>::fill(password).await?;
        let digest = token_hash(token);

        db::transaction(async |tx| {
            let acceptance = InvitationAcceptance::prepare(tx, digest).await?;
            self.invitations.accept(acceptance, &password).await
        })
        .await
    }

    /// Claims and sends up to 100 due invitations, one at a time.
    ///
    /// # Errors
    ///
    /// A claim failure stops the batch immediately. Send and acknowledgement
    /// failures allow the batch to continue. Returns the first such failure
    /// if the batch finishes.
    pub(crate) async fn deliver_pending_invitations(&self) -> laravel::Result<()> {
        let mut first_error = None;

        for _ in 0..100 {
            let Some(claim) = self.invitations.claim().await? else {
                break;
            };

            if let Err(error) = claim.deliver(&self.invitations).await {
                first_error.get_or_insert(error);
            }
        }

        first_error.map_or(Ok(()), Err)
    }
}

/// Tests registration, invitation acceptance and delivery failures.
#[cfg(test)]
mod tests {
    use laravel::{db, prelude::route, testing::prelude::*};

    use crate::{
        InviteUsers, IssueInvitation, User, UserFactory,
        http::handlers::{invitation_acceptances::InvitationAcceptances, registrations::Registrations},
        repository::{
            DatabaseInvitationRepository, DatabaseUsersRepository, MockInvitationRepository, MockUsersRepository,
        },
        testing::{MockAccounts, MockInvitations, assign_reader, mock_accounts_app, mock_invitations_app, with_actor},
    };

    use super::Service;

    /// A failed registration propagates the storage error and leaves no account.
    #[laravel::test(app = mock_accounts_app)]
    async fn registration_propagates_an_account_storage_error(app: Application) -> laravel::Result<()> {
        let failure = "Account storage unavailable";

        let mut repository = MockUsersRepository::new();

        repository
            .expect_insert()
            .once()
            .return_once(move |_| Err(laravel::Error::msg(failure)));

        app.swap(Service {
            repository,
            invitations: DatabaseInvitationRepository,
        });

        app.post(route!(Registrations::<MockAccounts>::store)?)
            .json(json!({ "name": "Guest", "email": "guest@example.test", "password": UserFactory::PASSWORD }))
            .await
            .assert_status(500)
            .assert_json_path("message", failure);

        app.assert_database_empty("users").await;

        Ok(())
    }

    /// A delivery batch reports a failed lease without acknowledging a delivery.
    #[laravel::test(app = mock_invitations_app)]
    async fn invitation_delivery_propagates_a_lease_error(app: Application) {
        let failure = "Invitation lease unavailable";

        let mut invitations = MockInvitationRepository::new();

        invitations
            .expect_claim()
            .once()
            .return_once(move || Err(laravel::Error::msg(failure)));

        invitations.expect_mark_delivered().never();

        app.swap(Service {
            repository: DatabaseUsersRepository,
            invitations,
        });

        let service = app.resolve::<MockInvitations>().await;
        let result = service.deliver_pending_invitations().await;

        assert_eq!(result.err().map(|e| e.to_string()).as_deref(), Some(failure));
    }

    /// A storage failure during acceptance propagates to the guest.
    #[laravel::test(app = mock_invitations_app)]
    async fn invitation_acceptance_propagates_a_repository_error(app: Application) -> laravel::Result<()> {
        let inviter = User::factory().create().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        with_actor(&app, &inviter, async |_, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;

            db::transaction(async |tx| {
                IssueInvitation::default()
                    .execute(
                        &permit,
                        tx,
                        None,
                        Ok(("Recipient".into(), "recipient@example.test".into())),
                    )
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

        app.swap(Service {
            repository: DatabaseUsersRepository,
            invitations,
        });

        app.post(route!(InvitationAcceptances::<MockInvitations>::store)?)
            .json(json!({ "token": token, "password": UserFactory::PASSWORD }))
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
