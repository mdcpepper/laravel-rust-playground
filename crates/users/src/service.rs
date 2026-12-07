//! Application service for user accounts and invitations.

use laravel::{
    db::{self, AnyTransaction},
    hash::PasswordHash,
    model::FillValue,
};

use roles::{InvitationRoles, Permit, ReadPermit, RoleKey, WritePermit};

use crate::{
    AccountPassword, CancelInvitation, InviteUsers, ListUsers, NewAccount, ResendInvitation, UserData, UserEmail,
    UserName, UsersPage,
    invitations::{InvitationAcceptance, token_hash},
    repository::{
        DatabaseInvitationRepository, DatabaseUsersRepository, InvitationRepository, PendingInvitation, UsersRepository,
    },
};

#[cfg(test)]
use crate::repository::MockUsersRepository;

/// Manages user accounts and invitations.
///
/// # Configure session authentication
///
/// The session guard uses a separate, private provider for account lookup
/// and credential updates. The call below asks Rust to use this service as
/// a `UserProvider<User = User>`. It fails the trait bound because the
/// account service only exposes domain operations. Configure the guard
/// through [`configure_session_auth`](crate::configure_session_auth) and
/// inject this service for listing or inviting accounts.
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
        self.repository.create(tx, laravel::str::ulid(), account).await
    }

    /// Reserves an email for a pending account without assigning any roles.
    ///
    /// Locks the inviter's current `users.invite` grant before validating
    /// the details. The account, invitation and encrypted delivery payload
    /// commit together. [Delivery](crate::invitations::deliver_pending) runs separately.
    ///
    /// Given an inviter extracted as `Authorized<User, InviteUsers>`, reuse
    /// the permit from the handler when calling the service.
    ///
    /// ```no_run
    /// # use roles::Authorized;
    /// # use users::{InviteUsers, User, UsersService, UserData, UserEmail, UserName};
    /// # async fn invite(inviter: Authorized<User, InviteUsers>, service: &UsersService, name: UserName, email: UserEmail) -> laravel::Result<UserData> {
    /// service.invite(inviter.permit(), name, email).await
    /// # }
    /// ```
    ///
    /// The role grant in this example approves an assignment to an existing
    /// recipient. Inviting someone creates a new account under the inviter's
    /// `users.invite` authority. Rust rejects `&Permit<GrantRoles>` where
    /// `invite` requires `&Permit<InviteUsers>`. See [`InviteUsers`] for
    /// the corresponding service call with the correct permit.
    ///
    /// ```compile_fail,E0308
    /// # use roles::{GrantRoles, Permit};
    /// # use users::UsersService;
    /// # async fn invite(service: &UsersService, grant: &Permit<GrantRoles>) -> laravel::Result<()> {
    /// service.invite(grant, "Recipient".into(), "invitee@example.test".into()).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 for revoked permission, field errors for invalid details or an equivalent email,
    /// or a storage or encryption error.
    #[expect(
        rustdoc::private_doc_tests,
        reason = "The doctest uses the public UsersService alias."
    )]
    pub async fn invite(
        &self,
        permit: &Permit<InviteUsers>,
        name: UserName,
        email: UserEmail,
    ) -> laravel::Result<UserData> {
        Ok(self.issue_invitation(permit, None, Ok((name, email))).await?.0)
    }

    /// Authorizes the requested assignments before reporting account field errors.
    /// The pending account, approved powers, and delivery commit together.
    ///
    /// # Errors
    ///
    /// Returns permission denials, input errors or a storage or encryption failure.
    pub(crate) async fn issue_invitation(
        &self,
        permit: &Permit<InviteUsers>,
        grants: Option<&Permit<InvitationRoles>>,
        details: laravel::Result<(UserName, UserEmail)>,
    ) -> laravel::Result<(UserData, Vec<RoleKey>)> {
        db::transaction(async |tx| {
            let (issue, user) = self.reserve_invitation(tx, permit, grants, details).await?;

            let requested_roles = issue.requested_roles();

            self.invitations.issue(issue).await?;

            Ok((user, requested_roles))
        })
        .await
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

    /// Counts active accounts and streams up to 15 in ascending ID order.
    ///
    /// Rechecks `users.list` in the caller's transaction before counting.
    /// An open [page](UsersPage) can finish after revocation.
    /// Other consumers of the account directory use this same operation.
    /// This boundary protects Rust service calls. Code with database credentials
    /// can still issue independent SQL under its database role's privileges.
    ///
    /// ```no_run
    /// # use laravel::db::AnyTransaction;
    /// # use roles::ActingUser;
    /// # use users::{ListUsers, User, UsersService};
    /// # async fn read(actor: &ActingUser<User>, service: &UsersService, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;
    /// let page = service.list_users(&permit, tx).await?;
    ///
    /// assert_eq!(page.current_page(), 2);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Passing only the transaction omits the required first argument.
    /// The transaction identifies where to read. The permit supplies whose
    /// permission to recheck and which page to fetch. See the [handler
    /// example](ListUsers) for how to pass both.
    ///
    /// ```compile_fail,E0061
    /// # use laravel::db::AnyTransaction;
    /// # use users::UsersService;
    /// # async fn read(service: &UsersService, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.list_users(tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// This call has two arguments, but the first has the wrong policy type.
    /// A grant permit carries a recipient for an assignment. Listing needs
    /// the actor and page approved by [`ListUsers`]. Ask the actor to
    /// authorize that page even if they also hold `roles.grant`.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{GrantRoles, Permit};
    /// # use users::UsersService;
    /// # async fn read(service: &UsersService, grant: &Permit<GrantRoles>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.list_users(grant, tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 if the account has lost `users.list`, or an error if the check or count fails.
    /// Reading a row can fail when the page is polled.
    #[expect(
        rustdoc::private_doc_tests,
        reason = "The doctests use the public UsersService alias."
    )]
    pub async fn list_users<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        self.repository.list(ReadPermit::check(permit, tx).await?).await
    }
}

#[cfg(test)]
impl Service<MockUsersRepository, DatabaseInvitationRepository> {
    /// Serves the supplied page once when its page number is requested.
    pub(crate) fn with_page(page: UsersPage<'static>) -> Self {
        let mut repository = MockUsersRepository::new();

        repository
            .expect_page()
            .with(mockall::predicate::eq(page.current_page()))
            .once()
            .return_once(move |_| Ok(page));

        Self {
            repository,
            invitations: DatabaseInvitationRepository,
        }
    }
}

/// Tests registration and invitation storage failures and user listing behavior.
#[cfg(test)]
mod tests {
    use laravel::{db, prelude::route, stream::TryStreamExt, testing::prelude::*};

    use crate::{
        InviteUsers, ListUsers, User, UserFactory,
        http::handlers::{
            invitation_acceptances::InvitationAcceptances, invitations::Invitations, registrations::Registrations,
        },
        repository::{
            DatabaseInvitationRepository, DatabaseUsersRepository, MockInvitationRepository, MockUsersRepository,
        },
        testing::{
            MockAccounts, MockInvitations, assign_reader, mock_accounts_app, mock_invitations_app, users_app,
            with_actor,
        },
    };

    use super::{Service, UsersService};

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

            let original = UsersService::default()
                .invite(&permit, "Original".into(), "blocked@example.test".into())
                .await?;

            app.travel(48.hours());

            let failure = "Invitation storage unavailable";

            let mut invitations = MockInvitationRepository::new();

            invitations
                .expect_issue()
                .once()
                .return_once(move |_| Err(laravel::Error::msg(failure)));

            app.swap(Service {
                repository: DatabaseUsersRepository,
                invitations,
            });

            app.post(route!(Invitations::<MockInvitations>::store)?)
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

            UsersService::default()
                .invite(&permit, "Recipient".into(), "recipient@example.test".into())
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

    /// A revoked request permit is denied before the mock repository receives a directory read.
    #[laravel::test(app = mock_accounts_app)]
    async fn revoking_directory_access_prevents_a_mock_read(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;

        assign_reader(&reader).await?;

        let mut repository = MockUsersRepository::new();
        repository.expect_page().never();

        app.swap(Service {
            repository,
            invitations: DatabaseInvitationRepository,
        });

        with_actor(&app, &reader, async |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;
            let service = app.resolve::<MockAccounts>().await;

            db::transaction(async |tx| {
                db::table("user_roles")
                    .filter(db::col("user_id").eq(actor.user().id))
                    .delete()
                    .await?;

                let error = service.list_users(&permit, tx).await.err().map(|error| error.status());

                assert_eq!(error, Some(laravel::http::StatusCode::FORBIDDEN));

                Ok(())
            })
            .await
        })
        .await
    }

    /// Reads the second page directly from the service after filling the first page.
    #[laravel::test(app = users_app)]
    async fn list_users_returns_the_approved_page(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;

        assign_reader(&reader).await?;

        with_actor(&app, &reader, async move |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;

            let mut users = User::factory().count(16).create().await?;

            users.push(actor.user().clone());
            users.sort_by_key(|user| user.id);

            let service = app.resolve::<UsersService>().await;

            let mut tx = db::begin().await?;
            let mut page = service.list_users(&permit, &mut tx).await?;

            assert_eq!(page.current_page(), 2);
            assert_eq!(page.per_page(), 15);
            assert_eq!(page.total(), 17);

            let mut accounts = Vec::new();

            while let Some(user) = page.try_next().await? {
                accounts.push((user.id, String::from(user.name), String::from(user.email)));
            }

            let expected: Vec<_> = users
                .into_iter()
                .skip(15)
                .map(|user| (user.id, user.name, user.email))
                .collect();

            assert_eq!(accounts, expected);

            Ok(())
        })
        .await
    }

    /// Reads a caller's uncommitted account, then checks it disappears on rollback.
    #[laravel::test(app = users_app)]
    async fn list_users_counts_and_reads_in_the_callers_transaction(app: Application) -> laravel::Result<()> {
        let mut tx = db::default_connection()?.outside_transaction().begin().await?;

        let reader = tx
            .scope(async |_| {
                let reader = User::factory().create().await?;

                assign_reader(&reader).await?;

                Ok(reader)
            })
            .await?;

        with_actor(&app, &reader, async move |app, actor| {
            let service = app.resolve::<UsersService>().await;

            tx.scope(async |tx| {
                let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;
                let page = service.list_users(&permit, tx).await?;

                assert_eq!(page.total(), 1);

                let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;

                assert_eq!(ids, [actor.user().id]);

                Ok(())
            })
            .await?;

            tx.rollback().await?;

            app.assert_model_missing(actor.user()).await;

            Ok(())
        })
        .await
    }

    /// Replaces an account after opening the page and expects the stream to yield its replacement.
    #[laravel::test(app = users_app)]
    async fn list_users_reads_rows_when_the_page_is_polled(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;

        assign_reader(&reader).await?;

        let reader_id = reader.id;

        with_actor(&app, &reader, async move |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;

            let original = User::factory().create().await?;

            let service = app.resolve::<UsersService>().await;

            db::transaction(async |tx| {
                let page = service.list_users(&permit, tx).await?;

                assert_eq!(page.total(), 2);

                original.delete().await?;

                let replacement = User::factory().create().await?;

                let mut expected = [reader_id, replacement.id];

                expected.sort_unstable();

                let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;

                assert_eq!(ids, expected);

                Ok(())
            })
            .await
        })
        .await
    }

    /// Checks that zero selects the first page and an oversized page keeps the total user count.
    #[laravel::test(app = users_app)]
    async fn list_users_clamps_out_of_range_page_numbers(app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;

        assign_reader(&user).await?;

        with_actor(&app, &user, async move |app, actor| {
            let service = app.resolve::<UsersService>().await;

            let first_page = actor.permit::<ListUsers>(ListUsers { page: 0 }).await?;
            let past_end_permit = actor.permit::<ListUsers>(ListUsers { page: u64::MAX }).await?;

            let mut tx = db::begin().await?;
            let mut first = service.list_users(&first_page, &mut tx).await?;

            assert_eq!(first.current_page(), 1);
            assert_eq!(first.try_next().await?.map(|row| row.id), Some(actor.user().id));

            drop(first);

            let mut past_end = service.list_users(&past_end_permit, &mut tx).await?;

            assert_eq!(past_end.current_page(), u64::from(u32::MAX));
            assert_eq!(past_end.total(), 1);

            assert!(
                past_end.try_next().await?.is_none(),
                "expected an empty page past the end"
            );

            Ok(())
        })
        .await
    }
}
