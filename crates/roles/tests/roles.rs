//! Feature coverage for role assignments.

mod support;

use laravel::db;
use laravel::testing::prelude::*;
use roles::{Permission, Role, RolesService};
use support::TestAccount;

/// Registers the grant endpoint against the roles crate's test account.
fn roles_app() -> Application {
    support::account_app()
        .with_providers(|providers| {
            providers.add(roles::RolesServiceProvider::for_user::<TestAccount>());
        })
        .create()
}

/// Gives an account an initial role assignment.
async fn assign_role(account: &TestAccount, role: Role) -> laravel::Result<()> {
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

    assign_role(&actor, Role::Staff).await?;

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
    db::table("role_permissions")
        .insert(db::values! { role: "delegates", permission: Permission::GrantRoles.key() })
        .await?;
    db::table("user_roles")
        .insert(db::values! { user_id: actor.id, role: "delegates" })
        .await?;

    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    db::table("roles").insert(db::values! { key: "night-auditor" }).await?;

    for role in ["staff", "manager", "night-auditor"] {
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

    assert_eq!(permissions, [Permission::GrantRoles, Permission::ListUsers]);

    app.assert_database_count("user_roles", 4).await;

    Ok(())
}

/// Manager authority is scoped to accounts other than the actor.
#[laravel::test(app = roles_app)]
async fn managers_cannot_grant_roles_to_themselves(app: Application) -> laravel::Result<()> {
    let manager = TestAccount::persist().await?;

    assign_role(&manager, Role::Manager).await?;

    let url = format!("/api/users/{}/roles", manager.id);

    app.post(&url)
        .acting_as(&manager)
        .json(json!({}))
        .await
        .assert_forbidden();

    app.post(&url)
        .acting_as(&manager)
        .json(json!({ "role": "staff" }))
        .await
        .assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": manager.id, "role": "staff" }))
        .await;

    Ok(())
}

/// Invalid grants report the offending field or the missing recipient without storing a role.
#[laravel::test(app = roles_app)]
async fn grants_require_a_known_role_and_existing_recipient(app: Application) -> laravel::Result<()> {
    let manager = TestAccount::persist().await?;

    assign_role(&manager, Role::Manager).await?;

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
            .json(json!({ "role": "staff" }))
            .await
            .assert_not_found();
    }

    app.assert_database_count("user_roles", 1).await;

    Ok(())
}

/// Runs the production cutover with legacy assignments already in place.
fn legacy_membership_app() -> Application {
    support::account_app()
        .with_migrations(db::migrations!("tests/legacy_memberships"))
        .with_providers(|providers| {
            providers.add(roles::RolesServiceProvider::for_user::<TestAccount>());
        })
        .create()
}

/// The cutover grants directory access to existing staff, with or without a manager assignment.
#[laravel::test(app = legacy_membership_app)]
async fn cutover_grants_users_list_to_existing_staff(app: Application) -> laravel::Result<()> {
    let roles = app.resolve::<RolesService>().await;

    for (id, expected) in [
        ("01ARZ3NDEKTSV4RRFFQ69G5FA0", vec![]),
        ("01ARZ3NDEKTSV4RRFFQ69G5FA1", vec![Permission::ListUsers]),
        ("01ARZ3NDEKTSV4RRFFQ69G5FA2", vec![Permission::GrantRoles]),
        (
            "01ARZ3NDEKTSV4RRFFQ69G5FA3",
            vec![Permission::GrantRoles, Permission::ListUsers],
        ),
    ] {
        assert_eq!(roles.permissions(id.parse()?).await?, expected);
    }

    Ok(())
}
