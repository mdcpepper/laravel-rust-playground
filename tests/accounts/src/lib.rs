//! Roleless account fixtures for the users and application test hosts.
//!
//! Assign roles separately to exercise the permissions granted by each test host.
//!
//! ```no_run
//! use test_accounts::Account;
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
//! Application tests assign roles explicitly and use the same host for each
//! session and the authenticated requests that follow it.

pub mod actor;
pub mod host;
mod repository;

pub use repository::{Account, AccountFixture, PASSWORD, Tenant, TwoTenants};
