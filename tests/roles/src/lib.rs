//! Minimal account schema and identities for testing the roles package.

mod repository;

use laravel::{
    Application,
    foundation::{ApplicationBuilder, ServiceProvider},
};

pub use repository::{TestAccount, allow_role_grants, seed_roles};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Installs the roles package with an account table supplied by the test host.
pub fn package_app(base_path: &str, provider: impl ServiceProvider) -> ApplicationBuilder {
    test_postgres::configure(Application::configure().for_testing(base_path))
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_migrations(migrations())
        .refresh_database()
}
