//! Feature coverage for role assignments.

#[path = "../../../tests/support/domain.rs"]
mod support;

use laravel::testing::prelude::*;
use roles::{Permission, Role, RolesService};
use support::{domain_app, with_roles};
use users::User;

/// Guests and signed-in non-managers cannot grant roles, even to an existing account.
#[laravel::test(app = domain_app)]
async fn granting_roles_requires_a_manager(app: Application) -> laravel::Result<()> {
    let target = User::factory().create().await?;

    let url = format!("/api/users/{}/roles", target.id);

    let body = json!({ "role": "manager" });

    app.post(&url).json(&body).await.assert_unauthorized();

    let actor = User::factory().create().await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    app.post("/api/users/42/roles")
        .acting_as(&actor)
        .json(&body)
        .await
        .assert_forbidden();

    with_roles(&actor, &[Role::Staff]).await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
        .await;

    Ok(())
}

/// A manager can grant each role using their session cookie, including on a retry.
#[laravel::test(app = domain_app)]
async fn a_manager_can_grant_any_role_to_another_user(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().email("reader@example.com").await?;

    with_roles(&manager, &[Role::Manager]).await?;

    let target = User::factory().create().await?;

    let url = format!("/api/users/{}/roles", target.id);

    let login = app.post("/test/login").await;

    login.assert_ok();

    app.post(&url)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({ "role": "manager" }))
        .await
        .assert_status(419);

    for role in ["staff", "manager"] {
        let body = json!({ "role": role });

        let assignment = json!({ "user_id": target.id, "role": role });

        app.post(&url)
            .with_cookies_from(&login)
            .json(&body)
            .await
            .assert_status(201)
            .assert_json(&assignment);

        app.post(&url)
            .with_cookies_from(&login)
            .json(&body)
            .await
            .assert_ok()
            .assert_json(&assignment);

        app.assert_database_has("user_roles", assignment).await;
    }

    let permissions = app.resolve::<RolesService>().await.permissions(target.id).await?;

    assert_eq!(permissions, [Permission::GrantRoles]);

    app.assert_database_count("user_roles", 3).await;

    app.get("/api/users").acting_as(&target).await.assert_ok();

    Ok(())
}

/// Manager authority is scoped to accounts other than the actor.
#[laravel::test(app = domain_app)]
async fn managers_cannot_grant_roles_to_themselves(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().await?;

    with_roles(&manager, &[Role::Manager]).await?;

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
#[laravel::test(app = domain_app)]
async fn grants_require_a_known_role_and_existing_recipient(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().await?;

    with_roles(&manager, &[Role::Manager]).await?;

    let target = User::factory().create().await?;

    let url = format!("/api/users/{}/roles", target.id);

    for invalid in [json!({ "role": "owner" }), json!({})] {
        app.post(&url)
            .acting_as(&manager)
            .json(invalid)
            .await
            .assert_status(422)
            .assert_invalid(&["role"]);
    }

    target.delete().await?;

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
