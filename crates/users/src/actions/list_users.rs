//! Listing the account page approved for the authenticated reader.

use std::future;

use laravel::db::Transaction;

use roles::{Permission, PermissionKey, Permit, Policy, ReadPermit, UserPermissions};

#[cfg(test)]
use crate::repository::MockUsersRepository;

use crate::{
    UsersPage,
    repository::{DatabaseUsersRepository, UsersRepository},
};

/// Reads the approved directory page through the selected account repository.
#[derive(Debug, Default)]
pub struct ListUsersAction<R = DatabaseUsersRepository> {
    /// Storage for the account directory.
    users: R,
}

impl<R: UsersRepository> ListUsersAction<R> {
    /// Counts active accounts and streams up to 15 in ascending ID order.
    ///
    /// Rechecks `users.list` in the caller's transaction before counting,
    /// subject to the credential verified for the issuing request.
    /// An open [page](UsersPage) can finish after revocation.
    /// Other consumers of the account directory use this same operation.
    /// This boundary protects calls to the action. Code with database credentials
    /// can still issue independent SQL under its database role's privileges.
    ///
    /// ```no_run
    /// # use laravel::db::Transaction;
    /// # use roles::ActingUser;
    /// # use users::{ListUsers, ListUsersAction, User};
    /// # async fn read(actor: &ActingUser<User>, action: &ListUsersAction, tx: &mut Transaction<'_>) -> laravel::Result<()> {
    /// let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;
    /// let page = action.execute(&permit, tx).await?;
    ///
    /// assert_eq!(page.current_page(), 2);
    ///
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
    /// # use laravel::db::Transaction;
    /// # use users::ListUsersAction;
    /// # async fn read(action: &ListUsersAction, tx: &mut Transaction<'_>) -> laravel::Result<()> {
    /// action.execute(tx).await?;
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
    /// # use laravel::db::Transaction;
    /// # use roles::{GrantRoles, Permit};
    /// # use users::ListUsersAction;
    /// # async fn read(action: &ListUsersAction, grant: &Permit<GrantRoles>, tx: &mut Transaction<'_>) -> laravel::Result<()> {
    /// action.execute(grant, tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 outside the issuing request or if the account has lost `users.list`.
    /// Errors from the permission check or count propagate.
    /// Reading a row can fail when the page is polled.
    pub async fn execute<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut Transaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        let read = ReadPermit::check(permit, tx).await?;

        self.users.list(read).await
    }
}

/// A request to list one page of active accounts.
///
/// # List the page requested by the verified account
///
/// Register the handler in the API group with [credential middleware](roles::api_credentials()).
/// [`Policy::Requires`] declares `users.list` for both permit issuance and
/// opening the page. Once the issuer checks permission, the policy clamps
/// the requested page to `1..=u32::MAX`. The permit binds that page to
/// this request. The handler collects IDs while the transaction is open
/// so a row error fails the whole response.
///
/// ```no_run
/// use laravel::{container::Inject, db, http::Json, pagination::Paginator, routing::Router};
/// use kernel::UserId;
/// use roles::{Authorized, api_credentials};
/// use users::{ListUsers, ListUsersAction, User};
///
/// fn routes(route: &mut Router) {
///     route.get("/directory/ids", page_ids).middleware(api_credentials::<User>());
/// }
///
/// async fn page_ids(
///     reader: Authorized<User, ListUsers>,
///     list_users: Inject<ListUsersAction>,
/// ) -> laravel::Result<Json<Paginator<UserId>>> {
///     db::transaction(async |tx| {
///         let page = list_users.execute(reader.permit(), tx).await?;
///         page.into_json(|user| user.id).await
///     }).await
/// }
/// ```
///
/// # Why the actor comes from the request
///
/// The middleware selects the session account or the owner of the bearer
/// token. For a token, both the owner's grants and the token's scopes must
/// include `users.list`. A Laravel `Authenticated<User>` alone cannot supply
/// the actor. Without the middleware, extraction returns `403` before the
/// handler runs. In HTTP tests, give the fixture a role with `users.list`
/// and send its session cookie to the protected route.
///
/// ```compile_fail,E0308
/// # use laravel::auth::Authenticated;
/// # use roles::ActingUser;
/// # use users::User;
/// fn actor(account: Authenticated<User>) -> ActingUser<User> {
///     account
/// }
/// ```
///
/// Even a caller holding the page query cannot wrap it in a fresh
/// permit. The fields in the following struct literal are private to
/// `roles`. Borrow `reader.permit()` in the handler to pass its decision on.
///
/// ```compile_fail,E0451
/// # use roles::Permit;
/// # use users::ListUsers;
/// fn redirect(old: Permit<ListUsers>, approved: ListUsers) -> Permit<ListUsers> {
///     Permit { approved, ..old }
/// }
/// ```
///
/// # Why a permit stays bound to one actor and page
///
/// The approved page number is visible through the permit. Assigning to
/// it would change the query after the policy ran. Rust rejects the write
/// because the permit lends its target through a shared reference. To request
/// another page in code, call `actor.permit::<ListUsers>(ListUsers { page: 3 })`.
///
/// ```compile_fail,E0594
/// # use roles::Permit;
/// # use users::ListUsers;
/// async fn change_page(permit: &Permit<ListUsers>) -> laravel::Result<()> {
///     permit.target()?.page = 3;
///
///     Ok(())
/// }
/// ```
///
/// Rust prevents a caller from replacing the permit's private request
/// binding. Even a second request from the same account needs a fresh
/// permit. Using the old permit to open the page returns `403`.
///
/// ```compile_fail,E0616
/// # use roles::Permit;
/// # use users::ListUsers;
/// fn rebind(old: &mut Permit<ListUsers>, current: Permit<ListUsers>) {
///     old.scope = current.scope;
/// }
/// ```
///
/// The listing permit approves reading one page. A role grant also needs
/// the `roles.grant` permission and an approved recipient. This call fails
/// because `GrantRoleAction::execute` expects `&Permit<GrantRoles>` and receives
/// `&Permit<ListUsers>`. Request a [grant permit](roles::GrantRoles) for the
/// recipient before calling the roles action.
///
/// ```compile_fail,E0308
/// # use laravel::db::Transaction;
/// # use roles::{Permit, RoleKey, GrantRoleAction};
/// # use users::ListUsers;
/// # async fn grant(action: &GrantRoleAction, reader: &Permit<ListUsers>, tx: &mut Transaction<'_>) -> laravel::Result<()> {
/// action.execute(reader, tx, Ok(RoleKey::new("auditor").into())).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct ListUsers {
    /// The requested page, clamped to `1..=u32::MAX` when the permit is issued.
    pub page: u64,
}

impl ListUsers {
    /// Permission checked at approval and again when opening the page.
    pub const PERMISSION: Permission = <Self as PermissionKey>::PERMISSION;
}

impl PermissionKey for ListUsers {
    const PERMISSION: Permission = Permission::new("users.list");
}

impl Policy for ListUsers {
    type Requires = Self;

    type Input = Self;
    type Target = Self;

    fn authorize_target(_: &UserPermissions, mut query: Self) -> impl Future<Output = laravel::Result<Self>> + Send {
        query.page = kernel::pagination::page_number(query.page);

        future::ready(Ok(query))
    }
}

#[cfg(test)]
impl ListUsersAction<MockUsersRepository> {
    /// Serves the supplied page once when its page number is requested.
    pub(crate) fn with_page(page: UsersPage<'static>) -> Self {
        let mut repository = MockUsersRepository::new();

        repository
            .expect_page()
            .with(mockall::predicate::eq(page.current_page()))
            .once()
            .return_once(move |_| Ok(page));

        Self { users: repository }
    }
}

#[cfg(test)]
mod tests {
    use laravel::{auth::Authenticatable, db, stream::TryStreamExt, testing::prelude::*};

    use test_accounts::Account;

    use crate::{
        InviteUsers, IssueInvitationAction,
        testing::{assign_reader, mock_accounts_app, users_app, verified_user, with_actor},
    };

    use super::{ListUsers, ListUsersAction, MockUsersRepository};

    /// A revoked request permit is denied before the mock repository receives a directory read.
    #[laravel::test(app = mock_accounts_app)]
    async fn revoking_directory_access_prevents_a_mock_read(app: Application) -> laravel::Result<()> {
        let reader = verified_user().await?;

        assign_reader(&reader).await?;

        let mut repository = MockUsersRepository::new();
        repository.expect_page().never();

        app.swap(ListUsersAction { users: repository });

        with_actor(&app, &reader, async |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;
            let list_users = app.resolve::<ListUsersAction<MockUsersRepository>>().await;

            db::transaction(async |tx| {
                db::table("user_roles")
                    .filter(db::col("user_id").eq(actor.user().auth_id()))
                    .delete()
                    .await?;

                let error = list_users.execute(&permit, tx).await.err().map(|error| error.status());

                assert_eq!(error, Some(laravel::http::StatusCode::FORBIDDEN));

                Ok(())
            })
            .await
        })
        .await
    }

    /// Reads the second page directly from the action after filling the first page.
    #[laravel::test(app = users_app)]
    async fn list_users_returns_the_approved_page(app: Application) -> laravel::Result<()> {
        let reader = verified_user().await?;

        assign_reader(&reader).await?;

        with_actor(&app, &reader, async move |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;

            let mut users = Account::create_verified(16).await?;

            users.push(Account::by_id(actor.user().auth_id()).await?);
            users.sort_by_key(|user| user.id);

            let list_users = app.resolve::<ListUsersAction>().await;

            let mut tx = db::begin().await?;
            let mut page = list_users.execute(&permit, &mut tx).await?;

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
                .map(|user| (kernel::UserId::from(user.id), user.name, user.email))
                .collect();

            assert_eq!(accounts, expected);

            Ok(())
        })
        .await
    }

    /// An invalid stored ID ends the public stream even when a valid account follows it.
    #[laravel::test(app = users_app)]
    async fn list_users_stops_after_an_invalid_id(app: Application) -> laravel::Result<()> {
        let reader = verified_user().await?;

        assign_reader(&reader).await?;

        // Sort the malformed ID before the reader's valid ULID.
        db::table("users")
            .insert(db::values! { id: "0000000000000000000000000I", name: "Invalid", email: "invalid@example.test", password: "unusable" })
            .await?;

        with_actor(&app, &reader, async move |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;
            let list_users = app.resolve::<ListUsersAction>().await;

            let mut tx = db::begin().await?;
            let mut page = list_users.execute(&permit, &mut tx).await?;

            assert_eq!(page.total(), 2);

            let error = page.try_next().await.err().map(|err| err.to_string());

            assert_eq!(error.as_deref(), Some("Enter a valid 26-character ULID."));
            assert!(page.try_next().await?.is_none(), "an invalid ID must end the stream");

            Ok(())
        })
        .await
    }

    /// Issues an invitation and lists active users using the caller's uncommitted grants.
    #[laravel::test(app = users_app)]
    async fn issuing_and_listing_share_the_callers_transaction(app: Application) -> laravel::Result<()> {
        let mut tx = db::default_connection()?.outside_transaction().begin().await?;

        let reader = tx
            .scope(async |_| {
                let reader = verified_user().await?;

                assign_reader(&reader).await?;

                db::table("role_permissions")
                    .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
                    .await?;

                Ok(reader)
            })
            .await?;

        with_actor(&app, &reader, async move |app, actor| {
            let issue = app.resolve::<IssueInvitationAction>().await;

            let list_users = app.resolve::<ListUsersAction>().await;

            let (invite, list) = tx
                .scope(async |_| {
                    Ok((
                        actor.permit::<InviteUsers>(()).await?,
                        actor.permit::<ListUsers>(ListUsers { page: 1 }).await?,
                    ))
                })
                .await?;

            let (pending, _) = issue
                .execute(&invite, &mut tx, Ok(("Invitee".into(), "invitee@example.test".into())))
                .await?;

            let page = list_users.execute(&list, &mut tx).await?;

            assert_eq!(page.total(), 1);

            let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;

            assert_eq!(ids, [kernel::UserId::from(actor.user().auth_id())]);

            tx.scope(async |_| {
                app.assert_database_has("invitations", json!({ "user_id": pending.id }))
                    .await;

                Ok(())
            })
            .await?;

            tx.rollback().await?;

            app.assert_database_missing("users", json!({ "id": actor.user().auth_id() }))
                .await;
            app.assert_database_missing("users", json!({ "id": pending.id })).await;

            app.assert_database_missing("invitations", json!({ "user_id": pending.id }))
                .await;

            Ok(())
        })
        .await
    }

    /// Replaces an account after opening the page and expects the stream to yield its replacement.
    #[laravel::test(app = users_app)]
    async fn list_users_reads_rows_when_the_page_is_polled(app: Application) -> laravel::Result<()> {
        let reader = verified_user().await?;

        assign_reader(&reader).await?;

        let reader_id = reader.auth_id();

        with_actor(&app, &reader, async move |app, actor| {
            let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;

            let original = Account::verified().create().await?;

            let list_users = app.resolve::<ListUsersAction>().await;

            db::transaction(async |tx| {
                let page = list_users.execute(&permit, tx).await?;

                assert_eq!(page.total(), 2);

                db::table("users")
                    .filter(db::col("id").eq(original.id))
                    .delete()
                    .await?;

                let replacement = Account::verified().create().await?;

                let mut expected = [reader_id, replacement.id].map(kernel::UserId::from);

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
        let user = verified_user().await?;

        assign_reader(&user).await?;

        with_actor(&app, &user, async move |app, actor| {
            let list_users = app.resolve::<ListUsersAction>().await;

            let first_page = actor.permit::<ListUsers>(ListUsers { page: 0 }).await?;
            let past_end_permit = actor.permit::<ListUsers>(ListUsers { page: u64::MAX }).await?;

            let mut tx = db::begin().await?;
            let mut first = list_users.execute(&first_page, &mut tx).await?;

            assert_eq!(first.current_page(), 1);
            assert_eq!(
                first.try_next().await?.map(|row| row.id),
                Some(actor.user().auth_id().into())
            );

            drop(first);

            let mut past_end = list_users.execute(&past_end_permit, &mut tx).await?;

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
