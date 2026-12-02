//! Account identities and application setup for the roles crate's own tests.

use laravel::{Application, auth::Authenticatable, db, hash::PasswordHash};

use crate::RolesServiceProvider;

/// An account that can own a role assignment and authenticate a test request.
#[derive(Clone, Debug)]
pub(crate) struct TestAccount {
    /// Primary key referenced by the role assignment.
    pub(crate) id: i64,
}

impl TestAccount {
    /// Inserts an account in the isolated test database.
    pub(crate) async fn create() -> laravel::Result<Self> {
        let id = db::table("users").insert_get_id(db::Values::new(), "id").await?;
        Ok(Self { id })
    }
}

impl Authenticatable for TestAccount {
    type Id = i64;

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

/// Registers the roles resource against a database containing account IDs.
pub(crate) fn roles_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_migrations(db::migrations!("tests/fixtures/migrations"))
        .with_providers(|providers| {
            providers.add(RolesServiceProvider::for_user::<TestAccount>());
        })
        .refresh_database()
        .create()
}
