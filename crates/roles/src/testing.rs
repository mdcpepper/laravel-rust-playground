//! Account identities and application setup for the roles crate's own tests.

use std::sync::Arc;

use laravel::{
    Application,
    auth::{Authenticated, Authorizable},
    db,
    foundation::ApplicationBuilder,
    http,
};

#[path = "../../../tests/support/database_url.rs"]
pub(crate) mod connection;
#[path = "../tests/support/mod.rs"]
mod support;
pub(crate) use support::{TestAccount, allow_role_grants};

use crate::{
    ActingUser, GrantRoles, ManageRoles, Permission, RolePolicy, RolesServiceProvider,
    http::authorized::AuthorizedUser, provider::Provider, repository::MockRolesRepository,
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

/// Simulates an earlier extractor having resolved permissions for a different identity.
#[http::middleware]
async fn other_accounts_snapshot(mut request: http::Request, next: http::Next) -> http::Response {
    request.extensions_mut().insert(Arc::new(crate::UserPermissions {
        id: TestAccount::new().id,
        permissions: vec![GrantRoles::PERMISSION],
    }));

    next.run(request).await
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
async fn permission_check(Authenticated(user): Authenticated<TestAccount>) -> laravel::Result<()> {
    ActingUser::new(user)?
        .permissions()
        .await?
        .authorize(RolePolicy::has_permission, VIEW_REPORTS)
        .await
}
