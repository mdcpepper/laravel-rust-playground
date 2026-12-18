//! Roleless account fixtures for the users and application test hosts.
//!
//! Include this module once at the test binary's root. Nested helpers can import
//! `crate::accounts::Account` and use the same row type. Assign roles separately.
//!
//! ```no_run
//! use crate::accounts::Account;
//! use laravel::testing::prelude::*;
//! use users::http::handlers::Users;
//!
//! # async fn check_access(app: Application) -> laravel::Result<()> {
//! let user = Account::unverified().email("Reader@example.test").create().await?;
//! let login = user.sign_in(&app).await?;
//! let response = app.get(route!(Users::index)?).with_cookies_from(&login).await;
//! response.assert_forbidden();
//! user.assert_authenticated(&response);
//! assert_eq!(Account::by_id(user.id).await?, user);
//! # Ok(())
//! # }
//! ```
//!
//! Users integration tests use these fixtures for account state and pass session
//! cookies to the authenticated actor route when composing actions.
//! The application still uses its existing setup for other
//! registration cases, sessions, passwords, tokens, seeders, roles and invitations (09).

use laravel::{
    auth::Authenticatable,
    db::{self, col, values},
    hash::PasswordHash,
    model::FillValue,
    str::{Ulid, ulid},
    testing::{TestResponse, prelude::*},
    time::Timestamp,
};
use users::{AccountPassword, http::handlers::sessions};

/// The known password for accounts created here. Tests of login itself can submit it directly.
pub const PASSWORD: &str = "factory password";

/// Public account data and timestamps, including for pending invitations.
#[derive(Debug, Clone, PartialEq, db::FromRow)]
pub struct Account {
    /// Stored account identifier.
    pub id: Ulid,
    /// Display name as stored.
    pub name: String,
    /// Email as stored, including any whitespace.
    pub email: String,
    /// Time of email verification, if verified.
    pub email_verified_at: Option<Timestamp>,
    /// Time of invitation acceptance, if accepted.
    pub invitation_accepted_at: Option<Timestamp>,
}

impl Account {
    /// Prepares a verified account without writing it or starting a session.
    pub fn verified() -> AccountFixture {
        AccountFixture {
            verified: true,
            email: None,
        }
    }

    /// Prepares an active account with an unverified email and no invitation.
    pub fn unverified() -> AccountFixture {
        AccountFixture {
            verified: false,
            email: None,
        }
    }

    /// Creates verified accounts in insertion order, each with its own address and no session.
    ///
    /// # Errors
    ///
    /// Returns the first password conversion or database error.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for a ULID.
    pub async fn create_verified(count: usize) -> laravel::Result<Vec<Self>> {
        let mut accounts = Vec::with_capacity(count);
        for _ in 0..count {
            accounts.push(Self::verified().create().await?);
        }
        Ok(accounts)
    }

    /// Loads the account with the given ID, even if it cannot sign in.
    ///
    /// # Errors
    ///
    /// Returns a storage error or a missing account error.
    pub async fn by_id(id: Ulid) -> laravel::Result<Self> {
        Self::rows().filter(col("id").eq(id)).sole().await
    }

    /// Loads a single account by its exact stored address, without the sign-in comparison.
    ///
    /// # Errors
    ///
    /// Returns a storage error or a missing account error.
    pub async fn by_email(email: &str) -> laravel::Result<Self> {
        Self::rows().filter(col("email").eq(email)).sole().await
    }

    /// Includes pending accounts and excludes credential columns.
    fn rows() -> db::Builder {
        db::table("users").select(["id", "name", "email", "email_verified_at", "invitation_accepted_at"])
    }

    /// Signs in through the real session route. Reuse the response with `with_cookies_from` on this host.
    ///
    /// # Errors
    ///
    /// Returns a routing error if this host has no session route.
    ///
    /// # Panics
    ///
    /// Panics if the fixture password fails or the session belongs to a different account.
    pub async fn sign_in(&self, app: &Application) -> laravel::Result<TestResponse> {
        let response = app
            .post(route!(sessions::store)?)
            .json(json!({ "email": self.email, "password": PASSWORD }))
            .await;

        response.assert_no_content();
        self.assert_authenticated(&response);
        Ok(response)
    }

    /// Checks the exact account in the response's session.
    ///
    /// # Panics
    ///
    /// Panics if the session is missing or does not contain this account's ID.
    #[track_caller]
    pub fn assert_authenticated(&self, response: &TestResponse) {
        response.assert_authenticated_as(&ExpectedSessionId(self.id));
    }
}

/// A roleless account to insert on the test host's current database connection.
#[derive(Debug)]
pub struct AccountFixture {
    /// Whether to set the email verification timestamp.
    verified: bool,
    /// An exact address override for tests of stored spelling and uniqueness.
    email: Option<String>,
}

impl AccountFixture {
    /// Stores the supplied address verbatim. PostgreSQL enforces email uniqueness.
    #[must_use]
    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Creates an account without signing in. By default, its address is unique to its ULID.
    ///
    /// # Errors
    ///
    /// Returns a password conversion or database error.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for the ULID.
    pub async fn create(self) -> laravel::Result<Account> {
        let id = ulid();
        let password = FillValue::<PasswordHash>::fill(AccountPassword::from(PASSWORD)).await?;
        let now = laravel::now().timestamp();

        db::table("users")
            .insert(values! {
                id: id,
                name: format!("Reader {id}"),
                email: self.email.unwrap_or_else(|| format!("reader-{id}@example.test")),
                email_verified_at: self.verified.then_some(now),
                password: password,
                created_at: now,
                updated_at: now,
            })
            .await?;

        Account::by_id(id).await
    }
}

/// Laravel compares serialized IDs in `assert_authenticated_as`. Keep this witness private to that assertion.
#[derive(Clone)]
struct ExpectedSessionId(Ulid);

impl Authenticatable for ExpectedSessionId {
    type Id = Ulid;

    fn auth_id(&self) -> Self::Id {
        self.0
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}
