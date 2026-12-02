//! The authenticatable user model, its directory policy, and its factory.

use laravel::{
    auth::{Authenticatable, Authorizable, RememberToken},
    hash::PasswordHash,
    model::{Faker, IntoCreate, create, factory, model},
    str::Ulid,
    time::Timestamp,
};

use roles::{All, CanListUsers, IsStaff, Policy, RequestUser, Requirement, WithQuery};

/// A user account that can authenticate with the application.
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

    /// Password hash used to verify login credentials.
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

/// A request to read one page of the user directory.
///
/// The approved query is read-only, even for the owner of a permit.
///
/// ```compile_fail,E0594
/// # use roles::Permit;
/// # use users::ListUsers;
/// # fn change_page(mut permit: Permit<ListUsers>) {
/// permit.query = ListUsers { page: 3 };
/// # }
/// ```
///
/// A directory read never authorizes a role grant.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{Permit, Role, RolesService};
/// # use users::ListUsers;
/// # async fn grant(service: &RolesService, reader: &Permit<ListUsers>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
/// service.grant_role(reader, tx, Role::Staff).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct ListUsers {
    /// The requested page, clamped to the paginator's range when the permit is issued.
    pub page: u64,
}

impl ListUsers {
    /// The page number of this directory query.
    pub fn page(&self) -> u64 {
        self.page
    }
}

impl Policy for ListUsers {
    type Actor = RequestUser<User>;
    type Input = Self;
    type Target = WithQuery<Self>;

    async fn authorize(actor: &Self::Actor, mut query: Self) -> laravel::Result<Self::Target> {
        actor.authorize(UserPolicy::view_any, ()).await?;
        query.page = query.page.clamp(1, u64::from(u32::MAX));
        Ok(WithQuery { query })
    }
}

/// Policies for user accounts and the directory.
#[derive(Debug)]
pub struct UserPolicy;

#[laravel::auth::policy]
impl UserPolicy {
    /// Directory readers need staff membership and permission to list accounts.
    pub fn view_any(actor: &RequestUser<User>) -> bool {
        All::<IsStaff, CanListUsers>::is_satisfied_by(actor.roles())
    }
}

/// Creates test users with verified email addresses by default.
#[factory(User)]
pub struct UserFactory;

impl UserFactory {
    /// Generates a verified account with a unique email and the test password.
    fn definition(fake: &mut Faker) -> impl IntoCreate<User> {
        create!(User {
            name: fake.name(),
            email: fake.unique().email(),
            email_verified_at: laravel::now(),
            password: "password",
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
    use roles::{Role, testing::request_user};

    use super::{ListUsers, User, UserPolicy};
    use crate::testing::users_app;

    /// The directory policy and permit agree for every combination of roles.
    #[laravel::test(app = users_app)]
    async fn view_any_requires_staff_membership_and_listing_permission(_app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;

        let forbidden = Err(StatusCode::FORBIDDEN);
        for (roles, expected) in [
            (vec![], forbidden),
            (vec![Role::Staff], forbidden),
            (vec![Role::Manager], forbidden),
            (vec![Role::Staff, Role::Manager], Ok(2)),
        ] {
            let actor = request_user(user.clone(), roles);
            let policy = actor.authorize(UserPolicy::view_any, ()).await.map_err(|e| e.status());
            let permit = actor
                .permit::<ListUsers>(ListUsers { page: 2 })
                .await
                .map(|permit| permit.query.page())
                .map_err(|e| e.status());

            assert_eq!(policy, expected.map(|_| ()), "policy for {:?}", actor.roles());
            assert_eq!(permit, expected, "permit for {:?}", actor.roles());
        }

        Ok(())
    }
}
