//! Tenant organisations and the periods of access that connect them to global accounts.
//!
//! A [browser session](roles::ActingUser) can [discover its tenancies](http::handlers::Tenancies)
//! before selecting a tenant. The lookup uses the verified account even when
//! several organisations have the same name or the account holds no roles.
//!
//! ## Provision a tenant
//!
//! Verify the environment and account ULID with the recipient through a trusted
//! channel. An existing registrant can manage a tenant before email verification.
//! An account reserved by a pending invitation cannot.
//!
//! Use the operator login for this command only. From the workspace root, run
//!
//! ```sh
//! SQLX_OFFLINE=true DATABASE_URL="$OPERATOR_DATABASE_URL" cargo run -p app -- tenants:create -- "Acme" "$ACCOUNT_ULID"
//! ```
//!
//! The name must be nonblank, contain no control characters and fit in 255
//! characters. The command prints the tenant ULID to stdout after commit.
//! Check that the recipient sees this ID under `tenant.id` in `GET /api/tenancies`
//! using their browser session. The entry's own `id` identifies their tenancy.
//!
//! The first tenancy receives the local `manager` role with only `roles.manage`
//! and no grant rules. The account-based role APIs do not see this grant.
//! No tenant is selected implicitly. Repeating a name creates another tenant.
//! If the connection fails during commit, check discovery before retrying.
//!
//! Invalid input, an ineligible recipient or a failed write aborts the command.
//! PostgreSQL rolls back the tenant, tenancy, role, permission and assignment
//! together. Only the provisioning procedure can invoke the private role writer
//! with the new identities. Keep the operator credentials out of HTTP and worker processes.
//!
//! ## Host setup
//!
//! Install [the provider](TenancyServiceProvider) with the same guard identity
//! as [roles](roles::RolesServiceProvider). The host supplies the global
//! `users` table and the `active_users` and `role_grant_recipients` views.
//! The tenancy migration exposes `role_grant_tenancies` for checking and locking a current recipient by
//! tenant, tenancy and account ID without exposing profile fields.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod actions;
mod data;
pub mod http;
mod provider;
mod repository;

pub use http::handlers::TenancyApi;
pub use provider::TenancyServiceProvider;
pub use repository::TenantTransaction;
