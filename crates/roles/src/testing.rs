//! Account identities and application setup for the roles crate's own tests.

use laravel::{
    Application,
    auth::{Authenticated, Authorizable},
    db,
    foundation::ApplicationBuilder,
};

#[path = "../tests/support/mod.rs"]
mod support;
pub(crate) use support::{TestAccount, allow_role_grants};

use crate::{
    ActingUser, GrantRoles, ManageRoles, Permission, RolePolicy, RolesServiceProvider,
    http::authorized::AuthorizedUser, provider::Provider, repository::MockRolesRepository, service::Service,
};

/// Permission contributed by this test host.
pub(crate) const VIEW_REPORTS: Permission = Permission::new("reports.view");

/// Runs the roles tests with the account fixture and production roles migrations.
pub(crate) fn roles_app() -> Application {
    configure().seed_once(support::test_roles).create()
}

/// Creates an account holding the seeded manager role with current management authority.
///
/// # Errors
///
/// Returns a storage error if the account, assignment or permission mapping cannot be inserted.
pub(crate) async fn management_account() -> laravel::Result<TestAccount> {
    let manager = TestAccount::persist().await?;

    db::table("user_roles")
        .insert(db::values! { user_id: manager.id, role: "manager" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "manager", permission: ManageRoles::PERMISSION.key() })
        .await?;

    Ok(manager)
}

/// Registers the mock service for role grant and authorization tests.
pub(crate) fn mock_roles_app() -> Application {
    type Check = AuthorizedUser<TestAccount, GrantRoles, MockRolesRepository>;
    let provider = Provider::<Service<MockRolesRepository>>::for_user::<TestAccount>();
    support::package_app(provider)
        .with_config(|config, _| VIEW_REPORTS.register(config))
        .with_routing(|routes, _| {
            routes.api(|route| {
                route.get("/grant-checks/{user}", async |_: Check, _: Check| {});
            });
        })
        .seed_once(support::test_roles)
        .create()
}

/// Seeds committed assignments so two database sessions can access the same roles.
pub(crate) fn roles_app_with_manager() -> Application {
    configure().seed_once(manager_roles).create()
}

/// A manager whose assignments are visible to both sides of a concurrent grant.
#[db::seeder]
async fn manager_roles() -> laravel::Result<()> {
    support::test_roles().await?;

    let manager = TestAccount::persist().await?;

    allow_role_grants("manager").await?;

    db::table("roles")
        .insert(db::values! { key: "delegates", name: "delegates" })
        .await?;

    db::table("role_grant_rules")
        .insert(db::values! {source: "manager", target: "reviewers"})
        .await?;

    allow_role_grants("delegates").await?;

    for role in ["reviewers", "manager"] {
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: role })
            .await?;
    }

    Ok(())
}

/// Configures an isolated test database and the role assignment routes.
fn configure() -> ApplicationBuilder {
    support::package_app(RolesServiceProvider::for_user::<TestAccount>())
        .with_config(|config, _| VIEW_REPORTS.register(config))
        .with_routing(|routes, _| {
            routes.api(|route| {
                route.get("/permission-check", permission_check);
            });
        })
}

/// Exercises a typed permission check for the signed-in account.
async fn permission_check(Authenticated(user): Authenticated<TestAccount>) -> laravel::Result<()> {
    ActingUser::new(user)
        .permissions()
        .await?
        .authorize(RolePolicy::has_permission, VIEW_REPORTS)
        .await
}
