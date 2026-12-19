//! Application settings for HTTP requests and database connections.
//!
//! # PostgreSQL credentials
//!
//! Give each process only its own `DATABASE_URL`. The HTTP server uses
//! `laravel_app`. The scheduler uses `laravel_worker` and the same `APP_KEY`
//! as the HTTP server. Use encrypted database sessions (`SESSION_ENCRYPT=true`).
//! The application needs database cache access to enforce guest attempt limits.
//!
//! Provision independent login roles with deployment-specific passwords.
//! Reserve the separate `laravel_operator` login for tenant provisioning.
//! No runtime login may own application objects, create schema objects,
//! bypass row security, inherit privileged grants or assume a privileged role.
//! Use a separate schema owner for migrations and checked query preparation.
//! Give that owner schema creation rights and keep the public schema closed
//! to untrusted writers.
//!
//! Supply `MIGRATION_DATABASE_URL` only to `just migrate` and `just sqlx-prepare`.
//! After migrations, apply `crates/app/database/postgres/grants.sql` as the
//! object owner. The local `just worker` recipe accepts `WORKER_DATABASE_URL`.
//! A permission error during login, session persistence or delivery should
//! prompt a check of the process login and installed grants. Keep owner
//! credentials out of the application environment.

mod cors;
mod database;
