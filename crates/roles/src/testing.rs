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

use crate::{Authorized, GrantRoles, Permission, RolePolicy, RolesServiceProvider, permit::acting_user};

/// Permission contributed by this test host.
pub(crate) const VIEW_REPORTS: Permission = Permission::new("reports.view");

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

    allow_role_grants("manager").await?;
    db::table("roles").insert(db::values! { key: "delegates" }).await?;

    for role in ["staff", "manager"] {
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: role })
            .await?;
    }

    Ok(())
}

/// Configures an isolated test database and the role assignment routes.
fn configure() -> ApplicationBuilder {
    support::account_app()
        .with_config(|config, _| VIEW_REPORTS.register(config))
        .with_providers(|providers| {
            providers.add(RolesServiceProvider::for_user::<TestAccount>());
        })
        .with_routing(|routes, _| {
            routes.api(|route| {
                route.get("/permission-check", permission_check);
                route.get(
                    "/grant-checks/{user}",
                    async |_: Authorized<TestAccount, GrantRoles>, _: Authorized<TestAccount, GrantRoles>| {},
                );
            });
        })
}

/// Exercises a typed permission check for the signed-in account.
async fn permission_check(Authenticated(user): Authenticated<TestAccount>) -> laravel::Result<()> {
    acting_user(user)
        .permissions()
        .await?
        .authorize(RolePolicy::has_permission, VIEW_REPORTS)
        .await
}
