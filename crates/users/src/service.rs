//! Application service for user accounts and invitations.

use laravel::db::AnyTransaction;

use crate::{
    NewAccount, UserData,
    repository::{DatabaseInvitationRepository, DatabaseUsersRepository, InvitationRepository, UsersRepository},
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
/// inject [`RegisterUserAction`](crate::RegisterUserAction) for account registration.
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

    /// Storage for invitation delivery.
    invitations: I,
}

impl<R: UsersRepository, I: InvitationRepository> Service<R, I> {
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

/// Tests delivery failures.
#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use crate::{
        repository::{DatabaseUsersRepository, MockInvitationRepository},
        testing::{MockInvitations, mock_invitations_app},
    };

    use super::Service;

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
}
