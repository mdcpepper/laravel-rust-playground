//! Account identities and application setup for the roles crate's own tests.

use laravel::{Application, auth::Authorizable, db, foundation::ApplicationBuilder};

#[path = "../../../tests/support/database_url.rs"]
pub(crate) mod connection;
#[path = "../tests/support/mod.rs"]
mod support;
pub(crate) use support::{TestAccount, allow_role_grants};

use crate::{
    ActingUser, GrantRoles, ManageRoles, Permission, RolePolicy, RolesServiceProvider,
    permit::{AuthorizedUser, testing::other_accounts_snapshot},
    provider::Provider,
    repository::MockRolesRepository,
};

/// Permission contributed by this test host.
pub(crate) const VIEW_REPORTS: Permission = Permission::new("reports.view");

/// Runs the roles tests with the account fixture and production roles migrations.
pub(crate) fn roles_app() -> Application {
    configure().seed_once(support::test_roles).create()
}

/// Gives the account `roles.manage` through the reviewers role.
///
/// # Errors
///
/// Returns a storage error if the account, assignment or permission mapping cannot be inserted.
pub(crate) async fn management_account() -> laravel::Result<TestAccount> {
    let account = TestAccount::persist().await?;

    db::table("user_roles")
        .insert(db::values! { user_id: account.id, role: "reviewers" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "reviewers", permission: ManageRoles::PERMISSION.key() })
        .await?;

    Ok(account)
}

/// Registers the mock repository for role grant and authorization tests.
pub(crate) fn mock_roles_app() -> Application {
    type Check = AuthorizedUser<TestAccount, GrantRoles, MockRolesRepository>;

    let provider = Provider::<MockRolesRepository>::for_user::<TestAccount>();

    support::package_app(provider)
        .with_config(|config, _| VIEW_REPORTS.register(config))
        .with_routing(|routes, _| {
            routes.api(|route| {
                route.get("/grant-checks/{user}", async |_: Check, _: Check| {});
                route
                    .get("/cached-grant-checks/{user}", async |_: Check| {})
                    .middleware(other_accounts_snapshot);
            });
        })
        .seed_once(support::test_roles)
        .create()
}

/// Seeds committed assignments so two database sessions can access the same roles.
pub(crate) fn roles_app_with_grantor() -> Application {
    configure().seed_once(seed_grantor).create()
}

/// Commits a grantor whose coordinators role can assign reviewers.
#[db::seeder]
async fn seed_grantor() -> laravel::Result<()> {
    support::test_roles().await?;

    let grantor = TestAccount::persist().await?;

    allow_role_grants("coordinators").await?;

    db::table("roles")
        .insert(db::values! { key: "delegates", name: "delegates" })
        .await?;

    db::table("role_grant_rules")
        .insert(db::values! {source: "coordinators", target: "reviewers"})
        .await?;

    allow_role_grants("delegates").await?;

    for role in ["reviewers", "coordinators"] {
        db::table("user_roles")
            .insert(db::values! { user_id: grantor.id, role: role })
            .await?;
    }

    Ok(())
}

/// Configures an isolated test database and the role assignment routes.
pub(crate) fn configure() -> ApplicationBuilder {
    support::package_app(RolesServiceProvider::for_user::<TestAccount>())
        .with_config(|config, _| VIEW_REPORTS.register(config))
        .with_routing(|routes, _| {
            routes.api(|route| {
                route.get("/permission-check", permission_check);
            });
        })
}

/// Exercises a typed permission check for the signed-in account.
async fn permission_check(actor: ActingUser<TestAccount>) -> laravel::Result<()> {
    actor
        .permissions()
        .await?
        .authorize(RolePolicy::has_permission, VIEW_REPORTS)
        .await
}
