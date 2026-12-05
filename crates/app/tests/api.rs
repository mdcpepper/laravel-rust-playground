//! Feature coverage for application API routing.

use laravel::{auth::Auth, db, prelude::route, testing::prelude::*};
use roles::{GrantRoles, PermissionCatalog};
use users::{AccountPassword, InviteUsers, ListUsers, User, UserFactory, http::handlers::Users};

#[path = "support/roles.rs"]
mod role_fixtures;
use role_fixtures::assign_role;

/// A fresh install has the declared permissions and no role definitions, permissions granted to roles, or assignments.
#[laravel::test]
async fn permission_catalog_matches_installed_packages(app: Application) -> laravel::Result<()> {
    let catalog = app.config().section::<PermissionCatalog>();

    let stored = db::table("permissions").order_by("key").pluck::<String>("key").await?;

    assert_eq!(stored, catalog.keys().collect::<Vec<_>>());

    assert_eq!(
        stored,
        [
            GrantRoles::PERMISSION.key(),
            InviteUsers::PERMISSION.key(),
            ListUsers::PERMISSION.key()
        ]
    );

    for table in ["roles", "role_permissions", "user_roles"] {
        app.assert_database_empty(table).await;
    }

    Ok(())
}

/// The API host exposes its health check and returns 404 for the removed starter routes.
#[laravel::test]
async fn the_api_host_exposes_its_health_check(app: Application) {
    app.get("/up").await.assert_ok();
    app.get("/").await.assert_not_found();
    app.get("/api/version").await.assert_not_found();

    app.post("/api/staff").json(json!({})).await.assert_not_found();
    app.post("/api/staff-invitations/accept")
        .json(json!({}))
        .await
        .assert_not_found();

    app.post("/api/invitations").json(json!({})).await.assert_unauthorized();
}

/// A signed-in manager can list accounts and grant a role using the recipient's listed ID.
#[laravel::test(app = app_with_login)]
async fn a_manager_grants_a_role_using_the_listed_account_id(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().email("manager@example.com").await?;

    let recipient = User::factory()
        .unverified()
        .create()
        .email("recipient@example.com")
        .await?;

    assign_role(
        &manager,
        "coordinators",
        &[ListUsers::PERMISSION, GrantRoles::PERMISSION],
    )
    .await?;

    db::table("roles").insert(db::values! { key: "readers" }).await?;

    db::table("role_permissions")
        .insert(db::values! { role: "readers", permission: ListUsers::PERMISSION.key() })
        .await?;

    let login = app.post("/test/login").await;
    login.assert_ok();

    let response = app.get(route!(Users::index)?).with_cookies_from(&login).await;

    let page = response.assert_ok().json();

    let listed_recipient = page["data"]
        .as_array()
        .expect("the page contains an array of accounts")
        .iter()
        .find(|user| user["email"] == recipient.email)
        .expect("the page includes the recipient");

    let id = listed_recipient["id"]
        .as_str()
        .expect("the listed account ID is a string");

    let grants = format!("/api/users/{id}/roles");

    app.post(&grants)
        .json(json!({ "role": "readers" }))
        .await
        .assert_unauthorized();

    app.post(&grants)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({ "role": "coordinators" }))
        .await
        .assert_status(419);

    app.post(&grants)
        .with_cookies_from(&login)
        .json(json!({ "role": "readers" }))
        .await
        .assert_status(201);

    app.assert_database_has("user_roles", json!({ "user_id": recipient.id, "role": "readers" }))
        .await;

    app.get(route!(Users::index)?).acting_as(&recipient).await.assert_ok();

    Ok(())
}

/// A granted role keeps both permissions across a rename and loses each as its mapping is removed.
#[laravel::test]
async fn granted_permissions_follow_a_role_through_rename_and_revocation(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().await?;
    let delegate = User::factory().create().await?;
    let target = User::factory().create().await?;

    let grant = format!("/api/users/{}/roles", target.id);

    assign_role(&manager, "delegates", &[GrantRoles::PERMISSION]).await?;

    db::table("roles").insert(db::values! { key: "readers" }).await?;

    db::table("roles").insert(db::values! { key: "operators" }).await?;

    for permission in [ListUsers::PERMISSION, GrantRoles::PERMISSION] {
        db::table("role_permissions")
            .insert(db::values! { role: "operators", permission: permission.key() })
            .await?;
    }

    app.get(route!(Users::index)?)
        .acting_as(&delegate)
        .await
        .assert_forbidden();

    app.post(format!("/api/users/{}/roles", delegate.id))
        .acting_as(&manager)
        .json(json!({ "role": "operators" }))
        .await
        .assert_status(201);

    app.get(route!(Users::index)?).acting_as(&delegate).await.assert_ok();

    db::table("roles")
        .filter(db::col("key").eq("operators"))
        .update(db::values! { key: "coordinators" })
        .await?;

    app.get(route!(Users::index)?).acting_as(&delegate).await.assert_ok();

    let mappings = db::table("role_permissions").filter(db::col("role").eq("coordinators"));

    mappings
        .clone()
        .filter(db::col("permission").eq(ListUsers::PERMISSION.key()))
        .delete()
        .await?;

    app.get(route!(Users::index)?)
        .acting_as(&delegate)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");

    app.post(&grant)
        .acting_as(&delegate)
        .json(json!({ "role": "readers" }))
        .await
        .assert_status(201);

    mappings
        .filter(db::col("permission").eq(GrantRoles::PERMISSION.key()))
        .delete()
        .await?;

    app.post(&grant)
        .acting_as(&delegate)
        .json(json!({ "role": "coordinators" }))
        .await
        .assert_forbidden();

    Ok(())
}

/// Adds a login route to exercise the session guard registered by the application.
fn app_with_login() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    User::sign_in(
                        &auth,
                        "manager@example.com",
                        AccountPassword::from(UserFactory::PASSWORD),
                    )
                    .await
                });
            });
        })
        .create()
}
