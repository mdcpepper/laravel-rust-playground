//! The authenticatable user model, its directory policy, and its factory.

use laravel::{
    auth::{Authenticatable, RememberToken},
    hash::PasswordHash,
    model::{Faker, IntoCreate, create, factory, model},
    str::Ulid,
    time::Timestamp,
};
use roles::{All, CanListUsers, IsStaff, Permit, RequestUser, Requirement};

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

/// Listing accounts requires staff membership and directory listing permission.
pub type ListUsers = All<IsStaff, CanListUsers>;

/// Proof that one account satisfies the directory requirements.
///
/// A directory read never authorizes a role grant.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{Role, RolesService};
/// # use users::ListUsersPermit;
/// # async fn grant(service: &RolesService, reader: &ListUsersPermit, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
/// service.grant_role(reader, tx, Role::Staff).await?;
/// # Ok(())
/// # }
/// ```
pub type ListUsersPermit = Permit<ListUsers>;

/// Policies for user accounts and the directory.
#[derive(Debug)]
pub struct UserPolicy;

#[laravel::auth::policy]
impl UserPolicy {
    /// Directory readers need staff membership and permission to list accounts.
    pub fn view_any(actor: &RequestUser<User>) -> bool {
        ListUsers::is_satisfied_by(actor.roles())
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
    use laravel::{auth::Authorizable, testing::prelude::*};
    use roles::{Role, testing::request_user};

    use super::{User, UserPolicy};
    use crate::testing::users_app;

    /// Laravel's directory ability requires both parts of the service guard.
    #[laravel::test(app = users_app)]
    async fn view_any_requires_staff_membership_and_listing_permission(_app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;

        for (roles, allowed) in [
            (vec![], false),
            (vec![Role::Staff], false),
            (vec![Role::Manager], false),
            (vec![Role::Staff, Role::Manager], true),
        ] {
            let actor = request_user(user.clone(), roles);
            assert_eq!(
                actor.can(UserPolicy::view_any, ()).await?,
                allowed,
                "roles: {:?}",
                actor.roles()
            );
        }
        Ok(())
    }
}
