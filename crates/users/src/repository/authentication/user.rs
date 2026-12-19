//! The active identity used by both guards and the proof for issuing tokens.

use std::fmt;

use laravel::{
    auth::{Auth, Authenticatable, RememberToken},
    hash::PasswordHash,
    str::Ulid,
    validation::InvalidInput,
};

use kernel::UserId;

use crate::{AccountPassword, access_tokens::SessionTokenOwner};

use super::{AuthUserRow, find_login_user};

/// An active account loaded for a session or a bearer credential.
///
/// Use [`User::id`] for the account and [`Authenticatable::auth_id`] for Laravel. The request
/// middleware supplies the [actor](roles::ActingUser) that can request a
/// permit. See [`crate::ListUsers`] for a complete directory handler.
///
/// ```
/// use kernel::UserId;
/// use roles::ActingUser;
/// use users::User;
///
/// fn account_id(actor: &ActingUser<User>) -> UserId {
///     actor.user().id()
/// }
/// ```
///
/// Public registrations can sign in before email verification. An invited
/// account stays pending until acceptance, even after its code expires.
/// The `active_users` view checks the account's `requires_invitation` flag and
/// acceptance timestamp. Authentication, listing and direct grants share that
/// decision even when PostgreSQL hides invitation rows from a caller.
///
/// The application can call `login_credentials` by normalized email and
/// `session_credentials` by ID. Each procedure returns one guard record or
/// null fields for a miss. The application cannot scan the credential columns.
/// Keep these lookups private and throttle password attempts at the HTTP boundary.
///
/// # Credential access
///
/// Laravel requires [`Authenticatable::auth_password`] and
/// [`Authenticatable::remember_token`] to validate sessions and remember
/// cookies. Anyone holding a `User` can call those trait methods. Treat their
/// results as secrets. Laravel fingerprints the hash so that changing the
/// password invalidates earlier sessions. Debug output omits both credentials
/// and HTTP responses select public fields from [`crate::UserData`].
///
/// ```compile_fail,E0616
/// use users::User;
/// fn read_password(user: &User) { let _ = &user.password; }
/// ```
///
/// ```compile_fail,E0616
/// use users::User;
/// fn read_token(user: &User) { let _ = &user.remember_token; }
/// ```
///
/// # Account storage
///
/// Callers outside the users package cannot turn a directory entry or an ID
/// into a `User`. The guard and bearer repository load an active account
/// after resolving the session or token.
///
/// ```compile_fail,E0277
/// use users::{User, UserData};
/// fn impersonate(entry: UserData) -> User { entry.into() }
/// ```
///
/// ```compile_fail,E0277
/// use laravel::str::Ulid;
/// use users::User;
/// fn impersonate(id: Ulid) -> User { id.into() }
/// ```
///
/// Read the directory through [an approved page](crate::ListUsers). The guard
/// identity cannot start an unrestricted account query or create accounts.
///
/// ```compile_fail,E0599
/// use users::User;
/// let _ = User::query();
/// ```
///
/// ```compile_fail,E0599
/// use users::User;
/// let _ = User::factory();
/// ```
///
/// The login record stays inside authentication storage.
/// Run `just check-permit-privacy` to check that a sibling in this crate
/// also cannot access that record, the provider or its credential writers.
///
/// ```compile_fail,E0603
/// use users::repository::authentication::AuthUserRow;
/// ```
#[derive(Clone)]
pub struct User {
    /// Identifier of the active account.
    id: UserId,

    /// Hash used for password verification and the session fingerprint.
    password: PasswordHash,

    /// Current persistent sign-in token, if any.
    remember_token: Option<RememberToken>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Authenticatable for User {
    type Id = Ulid;

    fn auth_id(&self) -> Ulid {
        self.id.into()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        Some(&self.password)
    }

    fn remember_token(&self) -> Option<&str> {
        self.remember_token.as_ref().map(RememberToken::as_str)
    }
}

impl User {
    /// Global account identifier, independent of the authentication driver.
    pub fn id(&self) -> UserId {
        self.id
    }

    /// Builds a guard identity from a checked, active account row.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid account ID or a missing password hash.
    pub(super) fn from_row(row: AuthUserRow) -> laravel::Result<Option<Self>> {
        let Some(id) = row.id else {
            return Ok(None);
        };

        Ok(Some(Self {
            id: id.parse().map_err(laravel::Error::msg)?,
            password: row
                .password
                .ok_or_else(|| laravel::Error::msg("Missing account password"))?,
            remember_token: row.remember_token,
        }))
    }

    /// Verifies an active account's password and signs it in through the session guard.
    ///
    /// The lookup uses the [account uniqueness comparison](crate::UserEmail).
    /// A pending account, a missing account and an incorrect password yield
    /// the same `email` field error.
    ///
    /// # Errors
    ///
    /// Returns a credential error or propagates a lookup, hashing or session error.
    pub(crate) async fn sign_in(auth: &Auth<Self>, email: &str, password: AccountPassword) -> laravel::Result<()> {
        let user = Self::verify_credentials(email, password).await?;

        auth.login(&user).await
    }

    /// Verifies an active account using the sign-in email comparison and exact password.
    ///
    /// # Errors
    ///
    /// Returns the common credential error or propagates a lookup or hashing failure.
    async fn verify_credentials(email: &str, password: AccountPassword) -> laravel::Result<Self> {
        let user = find_login_user(email).await?;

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
pub struct TokenOwner(UserId);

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
    pub(crate) fn id(&self) -> UserId {
        self.0
    }
}

impl From<SessionTokenOwner> for TokenOwner {
    fn from(owner: SessionTokenOwner) -> Self {
        Self(owner.id())
    }
}
