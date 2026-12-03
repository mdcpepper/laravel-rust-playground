//! Account identities and application setup for the roles crate's own tests.

use std::sync::Arc;

use laravel::{
    Application,
    auth::{Authenticatable, Authorizable},
    axum::Extension,
    db,
    foundation::ApplicationBuilder,
    hash::PasswordHash,
    http::{IntoResponse, Json},
    str::{self, Ulid},
    testing::prelude::json,
};

use users::User;

use crate::{
    AccountRoles, Authorized, CanListUsers, IsStaff, Permission, RequestUser, Role, RolePolicy, RolesServiceProvider,
    load_user_roles,
};

/// An in-memory identity for requests backed by a mock roles repository.
#[derive(Clone, Debug)]
pub(crate) struct TestAccount {
    /// ID used to authenticate the request.
    pub(crate) id: Ulid,
}

impl TestAccount {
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

/// Runs the roles tests with the production users and roles migrations.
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
    let manager = User::factory().create().email("manager@example.com").await?;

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
        .with_migrations(db::migrations!("../users/database/migrations"))
        .with_providers(|providers| {
            providers.add(RolesServiceProvider::for_user::<TestAccount>());
        })
        .with_routing(|routes, _| {
            routes.api(|route| {
                route
                    .get("/permission-check", permission_check)
                    .middleware(load_user_roles::<TestAccount>());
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

/// Exercises the typed policy through the authenticated request pipeline.
async fn permission_check(Extension(actor): Extension<Arc<RequestUser<TestAccount>>>) -> laravel::Result<()> {
    let account: &AccountRoles = actor.as_ref().as_ref();

    account
        .authorize(RolePolicy::has_permission, Permission::ListUsers)
        .await
}
