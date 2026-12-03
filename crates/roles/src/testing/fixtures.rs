//! Account identities and application setup for the roles crate's own tests.

use laravel::{
    Application,
    auth::{Authenticated, Authorizable},
    db,
    foundation::ApplicationBuilder,
};

#[path = "../../tests/support/mod.rs"]
mod support;
pub(crate) use support::TestAccount;

use crate::{Authorized, GrantRoles, Permission, Role, RolePolicy, RolesServiceProvider, permit::acting_user};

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
    db::table("roles").insert(db::values! { key: "delegates" }).await?;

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
        .authorize(RolePolicy::has_permission, Permission::ListUsers)
        .await
}
