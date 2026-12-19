//! Feature coverage for application API routing.

pub mod common;

use laravel::{db, http::Method, prelude::route, testing::prelude::*};

use common::{assign_role, locks, postgres, session_app};
use roles::{GrantRoles, ManageRoles, PermissionCatalog};
use test_accounts::Account;
use users::{InviteUsers, ListUsers, http::handlers::Users};

/// A fresh install has the declared permissions and no role definitions, permissions granted to roles, or assignments.
#[laravel::test(app = common::create)]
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
#[laravel::test(app = common::create)]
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

/// A grantor can assign a role by listed ID and retry in uppercase without duplicating it.
#[laravel::test(app = session_app)]
async fn a_grantor_can_assign_a_role_using_the_listed_account_id(app: Application) -> laravel::Result<()> {
    let grantor = Account::verified().create().await?;

    let recipient = Account::unverified().email("recipient@example.com").create().await?;

    assign_role(
        &grantor,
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

    let login = grantor.sign_in(&app).await?;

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
    let body_with_actor_id = json!({ "role": "readers", "actor_id": grantor.id });

    app.post(&grants).json(&body_with_actor_id).await.assert_unauthorized();

    app.post(&grants)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(body_with_actor_id)
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    assert_eq!(id, recipient.id.to_string().to_ascii_lowercase());
    let assignment = json!({ "user_id": id, "role": "readers" });

    let retry = format!("/api/users/{}/roles", id.to_ascii_uppercase());
    for (url, status) in [(grants, 201), (retry, 200)] {
        app.post(url)
            .with_cookies_from(&login)
            .json(json!({ "role": "readers" }))
            .await
            .assert_status(status)
            .assert_exact_json(&assignment);

        app.assert_database_has("user_roles", &assignment).await;
        app.assert_database_count("user_roles", 2).await;
    }

    let recipient_login = recipient.sign_in(&app).await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&recipient_login)
        .await
        .assert_ok();

    Ok(())
}

/// A session is required for discovery and same-origin protection applies to both writes.
#[laravel::test(app = session_app)]
async fn management_requires_a_session_and_rejects_forged_writes(app: Application) -> laravel::Result<()> {
    app.get("/api/permissions").await.assert_unauthorized();

    app.get("/api/roles").await.assert_unauthorized();

    app.post("/api/roles").json(json!({})).await.assert_unauthorized();

    app.patch("/api/roles/missing")
        .json(json!({"key":"invalid"}))
        .await
        .assert_unauthorized();

    let editor = Account::verified().create().await?;

    assign_role(&editor, "editors", &[ManageRoles::PERMISSION]).await?;

    let login = editor.sign_in(&app).await?;

    app.get("/api/permissions")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path(
            "data",
            json!(["roles.grant", "roles.manage", "users.invite", "users.list"]),
        );

    app.post("/api/roles")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"key":"other","name":"Other","permissions":[]}))
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    app.patch("/api/roles/editors")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"permissions":[]}))
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    app.get("/api/roles")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path(
            "data",
            json!([{"key":"editors","name":"editors","permissions":["roles.manage"],"grantable_roles":[]}]),
        );

    Ok(())
}

/// The same session sees newly granted powers, display name changes and individual revocations.
#[laravel::test(app = session_app)]
async fn granted_permissions_follow_a_role_through_rename_and_revocation(app: Application) -> laravel::Result<()> {
    let delegator = Account::verified().create().await?;
    let delegate = Account::verified().create().await?;
    let target = Account::verified().create().await?;

    let grant = format!("/api/users/{}/roles", target.id);

    assign_role(
        &delegator,
        "delegates",
        &[GrantRoles::PERMISSION, ManageRoles::PERMISSION],
    )
    .await?;

    db::table("roles")
        .insert(db::values! { key: "readers", name: "readers" })
        .await?;

    let delegator_login = delegator.sign_in(&app).await?;

    app.post("/api/roles")
        .with_cookies_from(&delegator_login)
        .json(json!({"key":"operators","name":"Operators","permissions":["roles.grant"],"grantable_roles":["readers"]}))
        .await
        .assert_status(201);

    let login = delegate.sign_in(&app).await?;

    app.patch("/api/roles/delegates")
        .with_cookies_from(&delegator_login)
        .json(json!({"grantable_roles":["operators"]}))
        .await
        .assert_ok();

    app.post(format!("/api/users/{}/roles", delegate.id))
        .with_cookies_from(&delegator_login)
        .json(json!({ "role": "operators" }))
        .await
        .assert_status(201);

    let url = "/api/roles/operators";

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_forbidden();

    app.patch(url)
        .with_cookies_from(&delegator_login)
        .json(json!({"permissions":["users.list","roles.grant","users.list"]}))
        .await
        .assert_ok()
        .assert_json_path("permissions", json!(["roles.grant", "users.list"]));

    app.patch(url)
        .with_cookies_from(&delegator_login)
        .json(json!({"permissions":["users.invite","unknown"]}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["permissions"]);

    let permissions = db::table("role_permissions")
        .filter(db::col("role").eq("operators"))
        .order_by("permission")
        .pluck::<String>("permission")
        .await?;

    assert_eq!(permissions, ["roles.grant", "users.list"]);

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok();

    app.patch(url)
        .with_cookies_from(&delegator_login)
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
        .with_cookies_from(&delegator_login)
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
        .with_cookies_from(&delegator_login)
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
#[laravel::test(app = common::create)]
async fn concurrent_rule_transfer_rechecks_each_grantors_paths(_fixture: Application) -> laravel::Result<()> {
    let losing = Account::verified().create().await?;
    let retaining = Account::verified().create().await?;
    let first = Account::verified().create().await?;
    let second = Account::verified().create().await?;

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
        let pool = sqlx::PgPool::connect(&test_postgres::database_url().await?).await?;

        let losing_login = losing.sign_in(&app).await?;
        let retaining_login = retaining.sign_in(&app).await?;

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
                .with_cookies_from(&losing_login)
                .json(&body),
            app.post(format!("/api/users/{}/roles", second.id))
                .with_cookies_from(&retaining_login)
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

/// The API explicitly sets a zero cache lifetime for cross-origin preflight responses.
#[laravel::test(app = common::create)]
async fn api_preflights_have_zero_max_age(app: Application) {
    app.request(Method::OPTIONS, "/api/invitations")
        .header("Origin", "https://client.example")
        .header("Access-Control-Request-Method", "POST")
        .await
        .assert_header("access-control-max-age", "0");
}

/// Directory readers can list accounts but cannot reserve one for an invitee.
#[laravel::test(app = common::create)]
async fn a_directory_reader_can_list_users_but_cannot_invite(app: Application) -> laravel::Result<()> {
    let user = Account::verified().create().await?;

    assign_role(&user, "readers", &[ListUsers::PERMISSION]).await?;

    let login = user.sign_in(&app).await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok();

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({ "name": "Recipient", "email": "recipient@example.test" }))
        .await
        .assert_forbidden();

    app.assert_database_count("users", 1).await;
    app.assert_database_empty("invitations").await;

    Ok(())
}
