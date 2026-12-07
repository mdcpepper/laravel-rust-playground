//! The authenticatable user model, its policy for listing users, and its factory.

use laravel::{
    auth::{Auth, Authenticatable, RememberToken},
    hash::PasswordHash,
    model::{Faker, IntoCreate, create, factory, model},
    str::Ulid,
    time::Timestamp,
    validation::InvalidInput,
};

use crate::{AccountPassword, repository::authentication};
use roles::{Permission, Policy, UserPermissions};

/// A stored account, including one awaiting invitation acceptance.
///
/// An account is pending while it has an invitation row and no
/// `invitation_accepted_at` timestamp. Even after expiry, it reserves its
/// email address. The `active_users` view excludes pending accounts from
/// login, session lookup and listing. The `role_grant_recipients` view
/// restricts direct grants to those same active accounts.
///
/// Public registration creates an active account with an unverified address.
#[model]
#[derive(Authenticatable)]
pub struct User {
    /// ULID generated when the account is created.
    pub id: Ulid,

    /// The user's display name.
    pub name: String,

    /// Unique email address for the account.
    pub email: String,

    /// When the email address was verified, or `None` while unverified.
    pub email_verified_at: Option<Timestamp>,

    /// When the invitation was accepted. Also `None` for public registrations.
    pub invitation_accepted_at: Option<Timestamp>,

    /// Password hash, or an unusable placeholder while the invitation is pending.
    #[serde(skip)]
    pub password: PasswordHash,

    /// Token used for persistent sign-in when the user selects “remember me”.
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,

    /// When the account was created.
    pub created_at: Timestamp,

    /// When the account was last updated.
    pub updated_at: Timestamp,
}

impl User {
    /// Verifies an active account's password and signs it in through the session guard.
    ///
    /// The lookup uses the [account uniqueness comparison](crate::UserEmail).
    /// A pending account, a missing account and an incorrect password yield
    /// the same `email` field error.
    ///
    /// # Errors
    ///
    /// Returns a credential error or propagates a lookup, hashing or session error.
    pub async fn sign_in(auth: &Auth<Self>, email: &str, password: AccountPassword) -> laravel::Result<()> {
        let user = authentication::find_login_user(email).await?;

        let matches = password
            .matches(user.as_ref().map(|user| user.password.clone()))
            .await?;

        let Some(user) = user.filter(|_| matches) else {
            return Err(InvalidInput::new()
                .with("email", "These credentials do not match our records.")
                .into());
        };

        auth.login(&user).await
    }
}

/// A request to list one page of active accounts.
///
/// # List the page requested by a signed-in user
///
/// A handler taking `Authorized<User, ListUsers>` receives the decision for
/// the page from the query string. The policy requires `users.list` and
/// records the actor and the clamped page number. This example handler
/// returns the IDs on the approved page. It collects them while the
/// transaction is open so a row error fails the whole response.
///
/// ```no_run
/// use laravel::{container::Inject, db, http::Json, str::Ulid, stream::TryStreamExt};
/// use roles::Authorized;
/// use users::{ListUsers, User, UsersService};
///
/// async fn page_ids(
///     reader: Authorized<User, ListUsers>,
///     users: Inject<UsersService>,
/// ) -> laravel::Result<Json<Vec<Ulid>>> {
///     db::transaction(async |tx| {
///         let page = users.list_users(reader.permit(), tx).await?;
///         let ids = page.map_ok(|user| user.id).try_collect().await?;
///         Ok(Json(ids))
///     }).await
/// }
/// ```
///
/// # Why the actor comes from the request
///
/// Loading a [`User`] gives access to a database record. The session guard
/// establishes who is making the request. The attempted shortcut below
/// fails at `roles::testing` because dependent crates cannot access the
/// internal test module. In an HTTP test, give the fixture a role with
/// `users.list` and send the request with `acting_as(&user)`.
///
/// ```compile_fail
/// # use users::{ListUsers, User};
/// # async fn read(user: User) -> laravel::Result<()> {
/// roles::testing::acting_user(user).permit::<ListUsers>(ListUsers { page: 1 }).await?;
/// # Ok(())
/// # }
/// ```
///
/// Even a caller holding [`ApprovedUsersPage`] cannot wrap it in a fresh
/// permit. The fields in the following struct literal are private to
/// `roles`. Borrow `reader.permit()` in the handler to pass its decision on.
///
/// ```compile_fail,E0451
/// # use roles::Permit;
/// # use users::{ApprovedUsersPage, ListUsers};
/// fn redirect(old: Permit<ListUsers>, approved: ApprovedUsersPage) -> Permit<ListUsers> {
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
///     permit.target()?.query.page = 3;
///     Ok(())
/// }
/// ```
///
/// Changing the actor would make the service recheck someone else's
/// permission. Rust rejects access to `actor_id` because the field is
/// private to the roles crate. Obtain a fresh permit from the signed-in
/// actor when handling another user's request.
///
/// ```compile_fail,E0616
/// # use laravel::str::ulid;
/// # use roles::Permit;
/// # use users::ListUsers;
/// fn change_actor(mut permit: Permit<ListUsers>) {
///     permit.actor_id = ulid();
/// }
/// ```
///
/// The listing permit approves reading one page. A role grant also needs
/// the `roles.grant` permission and an approved recipient. This call fails
/// because `grant_role` expects `&Permit<GrantRoles>` and receives
/// `&Permit<ListUsers>`. Request a [grant permit](../roles/struct.GrantRoles.html) for the
/// recipient before calling the roles service.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{Permit, RoleKey, RolesService};
/// # use users::ListUsers;
/// # async fn grant(service: &RolesService, reader: &Permit<ListUsers>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
/// service.grant_role(reader, tx, RoleKey::new("auditor")).await?;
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
    pub const PERMISSION: Permission = <Self as Policy>::PERMISSION;

    /// The requested page number.
    pub fn page(&self) -> u64 {
        self.page
    }
}

/// The page approved for the reader recorded by the permit.
#[derive(Debug)]
pub struct ApprovedUsersPage {
    /// The approved query with its page clamped to the supported range.
    pub query: ListUsers,
}

impl Policy for ListUsers {
    const PERMISSION: Permission = Permission::new("users.list");

    type Input = Self;
    type Target = ApprovedUsersPage;

    fn authorize_target(
        _: &UserPermissions,
        mut query: Self,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send {
        query.page = query.page.clamp(1, u64::from(u32::MAX));

        std::future::ready(Ok(ApprovedUsersPage { query }))
    }
}

/// Policies governing who can list users.
#[derive(Debug)]
pub struct UserPolicy;

#[laravel::auth::policy]
impl UserPolicy {
    /// Whether any assigned role grants permission to list users.
    pub fn view_any(actor: &UserPermissions) -> bool {
        actor.has(ListUsers::PERMISSION)
    }
}

/// Creates test users with verified email addresses by default.
#[factory(User)]
pub struct UserFactory;

impl UserFactory {
    /// Password for accounts created by this factory.
    pub const PASSWORD: &'static str = "factory password";

    /// Generates a verified account with a unique email and the test password.
    fn definition(fake: &mut Faker) -> impl IntoCreate<User> {
        create!(User {
            name: fake.name(),
            email: fake.unique().email(),
            email_verified_at: laravel::now(),
            password: AccountPassword::from(Self::PASSWORD),
        })
    }

    /// Configures the factory to create users with unverified email addresses.
    #[must_use]
    pub fn unverified(self) -> Self {
        self.state(|user, _| user.email_verified_at(None::<Timestamp>))
    }
}

#[cfg(test)]
mod tests {
    use laravel::{auth::Authorizable, http::StatusCode, testing::prelude::*};

    use crate::testing::{assign_reader, users_app, with_actor};

    use super::{ListUsers, User, UserPolicy};

    /// Issuance uses current permissions each time the same acting user requests a page.
    #[laravel::test(app = users_app)]
    async fn view_any_and_its_permit_require_users_list(app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;

        with_actor(&app, &user, async move |_app, actor| {
            assert_eq!(
                actor
                    .permit::<ListUsers>(ListUsers { page: 2 })
                    .await
                    .err()
                    .map(|e| e.status()),
                Some(StatusCode::FORBIDDEN)
            );

            assign_reader(actor.user()).await?;

            actor.permissions().await?.authorize(UserPolicy::view_any, ()).await?;

            let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;

            let target = permit.target()?;
            assert_eq!(target.query.page(), 2);

            Ok(())
        })
        .await
    }
}
