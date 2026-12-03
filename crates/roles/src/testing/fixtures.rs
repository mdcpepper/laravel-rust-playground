//! Account identities and application setup for the roles crate's own tests.

use std::sync::Arc;

use laravel::{
    Application,
    auth::Authorizable,
    axum::Extension,
    db,
    foundation::ApplicationBuilder,
    http::{IntoResponse, Json},
    testing::prelude::json,
};

#[path = "../../tests/support/mod.rs"]
mod support;
pub(crate) use support::TestAccount;

use crate::{
    AccountRoles, Authorized, CanListUsers, IsStaff, Permission, RequestUser, Role, RolePolicy, RolesServiceProvider,
    load_user_roles,
};

/// Runs the roles tests with the account fixture and production roles migrations.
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
    let manager = TestAccount::persist().await?;

    for role in [Role::Staff, Role::Manager] {
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: role })
            .await?;
    }

    Ok(())
}

/// Configures an isolated test database and the role assignment routes.
fn configure() -> ApplicationBuilder {
    support::account_app()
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
