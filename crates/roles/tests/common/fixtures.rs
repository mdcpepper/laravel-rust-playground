//! Account fixtures for role assignment and revocation.

use crate::GrantRoles;
use laravel::{
    Application,
    auth::Authenticatable,
    db,
    foundation::{ApplicationBuilder, ServiceProvider},
    hash::PasswordHash,
    str::{self, Ulid},
};

laravel::db::migrations!(fn migrations = "tests/migrations");

/// Installs the roles package with an account table supplied by the test host.
pub(crate) fn package_app(provider: impl ServiceProvider) -> ApplicationBuilder {
    test_postgres::configure(Application::configure().for_testing(env!("CARGO_MANIFEST_DIR")))
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_migrations(migrations())
        .refresh_database()
}

/// Creates the roles used by the assignment and revocation tests.
///
/// # Errors
///
/// Returns a database error if either role cannot be inserted.
#[db::seeder]
pub(crate) async fn seed_roles() -> laravel::Result<()> {
    for key in ["reviewers", "coordinators"] {
        db::table("roles").insert(db::values! { key: key, name: key }).await?;
    }

    Ok(())
}

/// Gives the specified role permission to assign roles in this test host.
///
/// # Errors
///
/// Returns a database error if the permission mapping cannot be inserted.
pub(crate) async fn allow_role_grants(role: &str) -> laravel::Result<()> {
    db::table("role_permissions")
        .insert(db::values! { role: role, permission: GrantRoles::PERMISSION.key() })
        .await?;

    Ok(())
}

/// An account identity for role authorization tests.
#[derive(Clone, Debug)]
pub(crate) struct TestAccount {
    /// ID used to authenticate the request.
    pub(crate) id: Ulid,
}

impl Default for TestAccount {
    fn default() -> Self {
        Self::new()
    }
}

impl TestAccount {
    /// Inserts an account that can be referenced by persisted role assignments.
    ///
    /// # Errors
    ///
    /// Returns a database error if the account cannot be inserted.
    pub(crate) async fn persist() -> laravel::Result<Self> {
        let account = Self::new();

        db::table("users").insert(db::values! { id: account.id }).await?;

        Ok(account)
    }

    /// Creates a distinct identity for the test request.
    pub(crate) fn new() -> Self {
        Self { id: str::ulid() }
    }
}

impl Authenticatable for TestAccount {
    type Id = Ulid;

    fn auth_id(&self) -> Self::Id {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}
