//! Feature coverage for application API routing.

use laravel::{auth::Auth, db, prelude::route, testing::prelude::*};
use roles::{GrantRoles, ManageRoles, PermissionCatalog};
use users::{AccountPassword, InviteUsers, ListUsers, User, UserFactory, http::handlers::Users};

#[path = "support/locks.rs"]
mod locks;
#[path = "support/postgres.rs"]
mod postgres;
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
            ManageRoles::PERMISSION.key(),
            InviteUsers::PERMISSION.key(),
            ListUsers::PERMISSION.key()
        ]
    );

    for table in ["roles", "role_permissions", "role_grant_rules", "user_roles"] {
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

    db::table("roles")
        .insert(db::values! { key: "readers", name: "readers" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "readers", permission: ListUsers::PERMISSION.key() })
        .await?;

    db::table("role_grant_rules")
        .insert(db::values! { source: "coordinators", target: "readers" })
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

/// A session is required for discovery and same-origin protection applies to both writes.
#[laravel::test(app = app_with_login)]
async fn management_requires_a_session_and_rejects_forged_writes(app: Application) -> laravel::Result<()> {
    app.get("/api/permissions").await.assert_unauthorized();

    app.get("/api/roles").await.assert_unauthorized();

    app.post("/api/roles").json(json!({})).await.assert_unauthorized();

    app.patch("/api/roles/missing")
        .json(json!({"key":"invalid"}))
        .await
        .assert_unauthorized();

    let manager = User::factory().create().email("manager@example.com").await?;

    assign_role(&manager, "editors", &[ManageRoles::PERMISSION]).await?;

    let login = app.post("/test/login").await;
    login.assert_ok();

    app.get("/api/permissions")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_exact_json(json!(["roles.grant", "roles.manage", "users.invite", "users.list"]));

    app.post("/api/roles")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"key":"other","name":"Other","permissions":[]}))
        .await
        .assert_status(419);

    app.patch("/api/roles/editors")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"permissions":[]}))
        .await
        .assert_status(419);

    app.get("/api/roles")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_exact_json(
            json!([{"key":"editors","name":"editors","permissions":["roles.manage"],"grantable_roles":[]}]),
        );

    Ok(())
}

/// The same session sees newly granted powers, display name changes and individual revocations.
#[laravel::test(app = app_with_login)]
async fn granted_permissions_follow_a_role_through_rename_and_revocation(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().await?;
    let delegate = User::factory().create().email("manager@example.com").await?;
    let target = User::factory().create().await?;

    let grant = format!("/api/users/{}/roles", target.id);

    assign_role(
        &manager,
        "delegates",
        &[GrantRoles::PERMISSION, ManageRoles::PERMISSION],
    )
    .await?;

    db::table("roles")
        .insert(db::values! { key: "readers", name: "readers" })
        .await?;

    app.post("/api/roles")
        .acting_as(&manager)
        .json(json!({"key":"operators","name":"Operators","permissions":["roles.grant"],"grantable_roles":["readers"]}))
        .await
        .assert_status(201);

    let login = app.post("/test/login").await;
    login.assert_ok();

    app.patch("/api/roles/delegates")
        .acting_as(&manager)
        .json(json!({"grantable_roles":["operators"]}))
        .await
        .assert_ok();

    app.post(format!("/api/users/{}/roles", delegate.id))
        .acting_as(&manager)
        .json(json!({ "role": "operators" }))
        .await
        .assert_status(201);

    let url = "/api/roles/operators";

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_forbidden();

    app.patch(url)
        .acting_as(&manager)
        .json(json!({"permissions":["roles.grant","users.list"]}))
        .await
        .assert_ok();

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok();

    app.patch(url)
        .acting_as(&manager)
        .json(json!({"name":"Coordinators"}))
        .await
        .assert_ok();

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok();

    app.assert_database_has("user_roles", json!({"user_id":delegate.id,"role":"operators"}))
        .await;

    app.patch(url)
        .acting_as(&manager)
        .json(json!({"permissions":["roles.grant"]}))
        .await
        .assert_ok();

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");

    app.post(&grant)
        .with_cookies_from(&login)
        .json(json!({ "role": "readers" }))
        .await
        .assert_status(201);

    app.patch(url)
        .acting_as(&manager)
        .json(json!({"permissions":[]}))
        .await
        .assert_ok();

    app.post(&grant)
        .with_cookies_from(&login)
        .json(json!({ "role": "operators" }))
        .await
        .assert_forbidden();

    Ok(())
}

/// A blocked grant uses the policy that commits first, including a newly added alternate path.
#[laravel::test]
async fn concurrent_rule_transfer_rechecks_each_grantors_paths(_fixture: Application) -> laravel::Result<()> {
    use laravel::db::sqlx::{self, Postgres};

    let losing = User::factory().create().await?;
    let retaining = User::factory().create().await?;
    let first = User::factory().create().await?;
    let second = User::factory().create().await?;

    assign_role(&losing, "original", &[GrantRoles::PERMISSION]).await?;
    assign_role(&retaining, "alternate", &[GrantRoles::PERMISSION]).await?;

    db::table("user_roles")
        .insert(db::values! {user_id: retaining.id, role: "original"})
        .await?;

    db::table("role_grant_rules")
        .insert(db::values! {source: "original", target: "original"})
        .await?;

    let app = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", postgres::commit_fixtures().await?)
        .create();

    app.boot().await?;

    app.scope(async || {
        let pool = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

        let mut edit = pool.begin().await?;

        sqlx::query("DELETE FROM role_grant_rules WHERE source = 'original' AND target = 'original'")
            .execute(&mut *edit)
            .await?;

        sqlx::query("INSERT INTO role_grant_rules (source, target) VALUES ('alternate','original')")
            .execute(&mut *edit)
            .await?;

        let body = json!({"role":"original"});

        let (denied, granted, committed) = tokio::join!(
            app.post(format!("/api/users/{}/roles", first.id))
                .acting_as(&losing)
                .json(&body),
            app.post(format!("/api/users/{}/roles", second.id))
                .acting_as(&retaining)
                .json(&body),
            async {
                locks::wait_for_blocked_sessions(&pool, 2).await?;

                Ok::<_, laravel::Error>(edit.commit().await?)
            }
        );

        committed?;

        denied.assert_forbidden();
        granted.assert_status(201);

        app.assert_database_missing("user_roles", json!({"user_id":first.id}))
            .await;

        app.assert_database_has("user_roles", json!({"user_id":second.id,"role":"original"}))
            .await;

        Ok(())
    })
    .await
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
