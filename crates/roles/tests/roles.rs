//! Feature coverage for role assignments.

mod support;

use laravel::db;
use laravel::testing::prelude::*;
use roles::{GrantRoles, PermissionCatalog, RolesService, RolesServiceProvider};
use support::{TestAccount, allow_role_grants};

/// Runs endpoint tests with roles chosen by the test host.
fn roles_app() -> Application {
    support::package_app(RolesServiceProvider::for_user::<TestAccount>())
        .seed_once(support::test_roles)
        .create()
}

/// Installs the package without any host-defined roles.
fn unseeded_app() -> Application {
    support::package_app(RolesServiceProvider::for_user::<TestAccount>()).create()
}

/// Installing the package registers its permissions and leaves the choice of roles to the host.
#[laravel::test(app = unseeded_app)]
async fn package_installs_its_permissions_with_an_empty_role_catalog(app: Application) -> laravel::Result<()> {
    app.assert_database_empty("roles").await;

    let keys = db::table("permissions").order_by("key").pluck::<String>("key").await?;

    assert_eq!(keys, [GrantRoles::PERMISSION.key()]);

    assert_eq!(
        keys,
        app.config().section::<PermissionCatalog>().keys().collect::<Vec<_>>()
    );

    Ok(())
}

/// Gives an account an initial role assignment.
async fn assign_role(account: &TestAccount, role: &str) -> laravel::Result<()> {
    db::table("user_roles")
        .insert(db::values! { user_id: account.id, role: role })
        .await?;

    Ok(())
}

/// Signed-in accounts without roles.grant cannot grant roles, even to an existing account.
#[laravel::test(app = roles_app)]
async fn granting_roles_requires_the_grant_permission(app: Application) -> laravel::Result<()> {
    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    let body = json!({ "role": "manager" });

    let actor = TestAccount::persist().await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    app.post("/api/users/42/roles")
        .acting_as(&actor)
        .json(&body)
        .await
        .assert_forbidden();

    assign_role(&actor, "reviewers").await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    assign_role(&actor, "manager").await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
        .await;

    Ok(())
}

/// An actor with roles.grant can grant each role, including on a retry.
#[laravel::test(app = roles_app)]
async fn a_custom_role_with_grant_permission_can_assign_roles(app: Application) -> laravel::Result<()> {
    let actor = TestAccount::persist().await?;

    db::table("roles").insert(db::values! { key: "delegates" }).await?;

    allow_role_grants("delegates").await?;

    db::table("user_roles")
        .insert(db::values! { user_id: actor.id, role: "delegates" })
        .await?;

    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    db::table("roles").insert(db::values! { key: "night-auditor" }).await?;

    for role in ["reviewers", "manager", "night-auditor"] {
        let body = json!({ "role": role });

        let assignment = json!({ "user_id": target.id, "role": role });

        app.post(&url)
            .acting_as(&actor)
            .json(&body)
            .await
            .assert_status(201)
            .assert_exact_json(&assignment);

        app.post(&url)
            .acting_as(&actor)
            .json(&body)
            .await
            .assert_ok()
            .assert_exact_json(&assignment);

        app.assert_database_has("user_roles", assignment).await;
    }

    let permissions = app.resolve::<RolesService>().await.permissions(target.id).await?;

    assert!(permissions.is_empty(), "none of the assigned roles can grant roles");

    app.assert_database_count("user_roles", 4).await;

    Ok(())
}

/// Manager authority is scoped to accounts other than the actor.
#[laravel::test(app = roles_app)]
async fn managers_cannot_grant_roles_to_themselves(app: Application) -> laravel::Result<()> {
    let manager = TestAccount::persist().await?;

    allow_role_grants("manager").await?;

    assign_role(&manager, "manager").await?;

    let url = format!("/api/users/{}/roles", manager.id);

    app.post(&url)
        .acting_as(&manager)
        .json(json!({}))
        .await
        .assert_forbidden();

    app.post(&url)
        .acting_as(&manager)
        .json(json!({ "role": "reviewers" }))
        .await
        .assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": manager.id, "role": "reviewers" }))
        .await;

    Ok(())
}

/// Invalid grants report the offending field or the missing recipient without storing a role.
#[laravel::test(app = roles_app)]
async fn grants_require_a_known_role_and_existing_recipient(app: Application) -> laravel::Result<()> {
    let manager = TestAccount::persist().await?;

    allow_role_grants("manager").await?;

    assign_role(&manager, "manager").await?;

    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    for invalid in [
        json!({ "role": "owner" }),
        json!({ "role": "night\0auditor" }),
        json!({}),
    ] {
        app.post(&url)
            .acting_as(&manager)
            .json(invalid)
            .await
            .assert_status(422)
            .assert_invalid(&["role"]);
    }

    db::table("users").filter(db::col("id").eq(target.id)).delete().await?;

    for missing_recipient in [url.as_str(), "/api/users/42/roles"] {
        app.post(missing_recipient)
            .acting_as(&manager)
            .json(json!({ "role": "reviewers" }))
            .await
            .assert_not_found();
    }

    app.assert_database_count("user_roles", 1).await;

    Ok(())
}
