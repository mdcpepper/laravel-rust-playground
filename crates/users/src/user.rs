//! The authenticatable user model, token issuance proof and account factory.

use laravel::{
    auth::{Auth, Authenticatable, RememberToken},
    hash::PasswordHash,
    model::{Faker, IntoCreate, create, factory, model},
    str::Ulid,
    time::Timestamp,
    validation::InvalidInput,
};

use crate::{AccountPassword, access_tokens::SessionTokenOwner, repository::authentication};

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
        let user = Self::verify_credentials(email, password).await?;

        auth.login(&user).await
    }

    /// Verifies an active account using the sign-in email comparison and exact password.
    ///
    /// # Errors
    ///
    /// Returns the common credential error or propagates a lookup or hashing failure.
    async fn verify_credentials(email: &str, password: AccountPassword) -> laravel::Result<Self> {
        let user = authentication::find_login_user(email).await?;

        let matches = password
            .matches(user.as_ref().map(|user| user.password.clone()))
            .await?;

        let Some(user) = user.filter(|_| matches) else {
            return Err(InvalidInput::new()
                .with("email", "These credentials do not match our records.")
                .into());
        };

        Ok(user)
    }
}

/// The verified owner of a new personal access token.
///
/// For CLI requests, the server verifies the active account's password.
/// For browser requests, the handler converts the [session proof](SessionTokenOwner)
/// into the same issuance proof. The action passes this proof to storage,
/// which uses it to set the token's owner.
///
/// ```
/// use users::access_tokens::{SessionTokenOwner, TokenOwner};
///
/// fn issue_owner(session: SessionTokenOwner) -> TokenOwner {
///     session.into()
/// }
/// ```
///
/// An account ID alone cannot supply the owner.
///
/// ```compile_fail,E0277
/// # use laravel::str::Ulid;
/// # use users::access_tokens::TokenOwner;
/// fn issue_owner(id: Ulid) -> TokenOwner { id.into() }
/// ```
#[derive(Debug)]
pub struct TokenOwner(Ulid);

impl TokenOwner {
    /// Verifies the CLI credentials before binding the issuing account.
    ///
    /// # Errors
    ///
    /// Returns a credential error or propagates a lookup or hashing failure.
    pub(crate) async fn verify_password(email: &str, password: AccountPassword) -> laravel::Result<Self> {
        let user = User::verify_credentials(email, password).await?;

        Ok(Self(user.id))
    }

    /// Account ID to bind when inserting the token.
    pub(crate) fn id(&self) -> Ulid {
        self.0
    }
}

impl From<SessionTokenOwner> for TokenOwner {
    fn from(owner: SessionTokenOwner) -> Self {
        Self(owner.id())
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
