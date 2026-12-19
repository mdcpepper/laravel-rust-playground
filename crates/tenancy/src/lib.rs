//! Tenant organisations and the periods of access that connect them to global accounts.
//!
//! A [browser session](roles::ActingUser) can [discover its tenancies](http::handlers::Tenancies)
//! before selecting a tenant. The lookup uses the verified account even when
//! several organisations have the same name or the account holds no roles.
//!
//! Install [the provider](TenancyServiceProvider) with the same guard identity
//! as [roles](roles::RolesServiceProvider). The host supplies the global
//! `users` table and `active_users` view. The tenancy migration exposes
//! `role_grant_tenancies` for checking and locking a current recipient by
//! tenant, tenancy and account ID without exposing profile fields.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod actions;
mod data;
pub mod http;
mod provider;
mod repository;

pub use http::handlers::TenancyApi;
pub use provider::TenancyServiceProvider;
