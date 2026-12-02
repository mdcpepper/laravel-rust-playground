//! Account identities and application setup for the roles crate's own tests.

use laravel::{
    Application,
    auth::Authenticatable,
    db,
    foundation::ApplicationBuilder,
    hash::PasswordHash,
    http::{IntoResponse, Json},
    str::{self, Ulid},
    testing::prelude::json,
};

use crate::{Authorized, CanListUsers, IsStaff, Role, RolesServiceProvider, load_user_roles};

/// An account that can own a role assignment and authenticate a test request.
#[derive(Clone, Debug)]
pub(crate) struct TestAccount {
    /// Primary key referenced by the role assignment.
    pub(crate) id: Ulid,
}

impl TestAccount {
    /// Inserts an account in the isolated test database.
    pub(crate) async fn create() -> laravel::Result<Self> {
        let id = str::ulid();

        db::table("users").insert(db::values! { id: id }).await?;

        Ok(Self { id })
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

/// Registers the roles resource against a database containing account IDs.
pub(crate) fn roles_app() -> Application {
    configure().create()
}

/// Seeds committed assignments so two database sessions can access the same roles.
pub(crate) fn roles_app_with_manager() -> Application {
    configure().seed_once(manager_roles).create()
}

/// A manager whose assignments are visible to both sides of a concurrent grant.
#[db::seeder]
async fn manager_roles() -> laravel::Result<()> {
    let manager = TestAccount::create().await?;
    for role in [Role::Staff, Role::Manager] {
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: role })
            .await?;
    }
    Ok(())
}

/// Configures an isolated test database and the role assignment routes.
fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_migrations(db::migrations!("tests/fixtures/migrations"))
        .with_providers(|providers| {
            providers.add(RolesServiceProvider::for_user::<TestAccount>());
        })
        .with_routing(|routes, _| {
            routes.api(|route| {
                route
                    .get("/staff-directory-reader", staff_directory_reader)
                    .middleware(load_user_roles::<TestAccount>());
            });
        })
        .refresh_database()
}

/// Reports the account and roles seen by each permission argument.
async fn staff_directory_reader(
    staff: Authorized<TestAccount, IsStaff>,
    reader: Authorized<TestAccount, CanListUsers>,
) -> impl IntoResponse {
    Json(json!({
        "staff": staff.user().id,
        "reader": reader.user().id,
        "roles": reader.roles(),
    }))
}
