//! Trusted tenant creation and discovery by the first manager.

pub mod common;

use common::{TwoTenants, postgres};
use laravel::{db, str::ulid, testing::prelude::*};
use sqlx::{Acquire, PgPool, postgres::PgConnectOptions};
use test_accounts::Account;

/// Provisioning creates only the local management grant and reports the discoverable tenant.
#[laravel::test(app = common::create)]
async fn the_first_manager_discovers_the_reported_tenant(app: Application) -> laravel::Result<()> {
    assert_empty(&app).await;
    let manager = Account::unverified().create().await?;
    let browser = manager.sign_in(&app).await?;

    let result = app
        .command_args(["tenants:create", "Acme", &manager.id.to_string()])
        .await;
    result.assert_successful();

    let response = app.get("/api/tenancies").with_cookies_from(&browser).await;
    response
        .assert_ok()
        .assert_json_count_at("data", 1)
        .assert_json_path("data.0.tenant.name", "Acme");
    let page = response.json();
    let tenant = page["data"][0]["tenant"]["id"].as_str().unwrap();
    let tenancy = page["data"][0]["id"].as_str().unwrap();
    assert_eq!(result.output().trim(), tenant);
    app.assert_database_has("tenant_roles", json!({"tenant_id":tenant,"key":"manager"}))
        .await;
    app.assert_database_count("tenant_role_permissions", 1).await;
    app.assert_database_has(
        "tenant_role_permissions",
        json!({"tenant_id":tenant,"role":"manager","permission":"roles.manage"}),
    )
    .await;
    app.assert_database_empty("tenant_role_grant_rules").await;
    app.assert_database_count("tenancy_roles", 1).await;
    app.assert_database_has(
        "tenancy_roles",
        json!({"tenant_id":tenant,"tenancy_id":tenancy,"role":"manager"}),
    )
    .await;
    app.assert_database_empty("roles").await;
    app.assert_database_empty("user_roles").await;
    Ok(())
}

/// Nothing is installed implicitly and a failed provisioning leaves no local state.
async fn assert_empty(app: &Application) {
    for table in [
        "tenants",
        "tenancies",
        "tenant_roles",
        "tenant_role_permissions",
        "tenant_role_grant_rules",
        "tenancy_roles",
    ] {
        app.assert_database_empty(table).await;
    }
}

/// A pending reservation is ineligible even with no visible invitation.
#[laravel::test(app = common::create)]
async fn invalid_input_cannot_create_an_organisation(app: Application) -> laravel::Result<()> {
    let manager = Account::verified().create().await?.id.to_string();
    let pending = Account::unverified().create().await?.id.to_string();
    db::table("users")
        .filter(db::col("id").eq(&pending))
        .update(db::values! {requires_invitation: true})
        .await?;

    for id in [pending, ulid().to_string(), "not-an-id".to_owned()] {
        app.command_args(["tenants:create", "Acme", &id]).await.assert_failed();
        assert_empty(&app).await;
    }

    for name in [" ", "Acme\nLtd", &"x".repeat(256)] {
        app.command_args(["tenants:create", name, &manager])
            .await
            .assert_failed();
        assert_empty(&app).await;
    }
    Ok(())
}

/// Separate from the owner, web and worker logins.
fn operator(database: &PgConnectOptions) -> PgConnectOptions {
    database.clone().username("laravel_operator").password("operator")
}

/// Real transaction failures, including a failure deferred until COMMIT, never print a tenant ID.
#[laravel::test(app = common::create)]
async fn each_write_and_commit_can_abort_provisioning(_fixtures: Application) -> laravel::Result<()> {
    let account = Account::verified().create().await?.id.to_string();
    let database = postgres::runtime_database().await?;
    let owner = PgPool::connect_with(database.clone()).await?;
    let app = postgres::runtime(operator(&database)).await?;

    sqlx::raw_sql(include_str!("queries/fail_provisioning.sql"))
        .execute(&owner)
        .await?;
    for step in ["tenant", "tenancy", "role", "permission", "assignment", "commit"] {
        sqlx::query("INSERT INTO failure_point VALUES ($1)")
            .bind(step)
            .execute(&owner)
            .await?;
        let result = app
            .scope(async || app.command_args(["tenants:create", "Acme", &account]).await)
            .await;
        result
            .assert_failed()
            .assert_error_output_contains(&format!("injected failure after {step}"));
        assert!(result.output().is_empty());
        let rows: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM tenants) + (SELECT count(*) FROM tenancies)
            + (SELECT count(*) FROM tenant_roles) + (SELECT count(*) FROM tenant_role_permissions)
            + (SELECT count(*) FROM tenant_role_grant_rules) + (SELECT count(*) FROM tenancy_roles)",
        )
        .fetch_one(&owner)
        .await?;
        assert_eq!(rows, 0, "{step}");
        sqlx::query("DELETE FROM failure_point").execute(&owner).await?;
    }
    Ok(())
}

/// An outer transaction cannot be rebound by another command after its first scope ends.
#[laravel::test(app = common::create)]
async fn a_second_creation_cannot_replace_the_transaction_selection(app: Application) -> laravel::Result<()> {
    let id = Account::verified().create().await?.id.to_string();
    let first = app.command_args(["tenants:create", "Acme", &id]).await;
    first.assert_successful();
    app.command_args(["tenants:create", "Globex", &id])
        .await
        .assert_failed()
        .assert_error_output_contains("already has a tenant");
    app.assert_database_count("tenants", 1).await;
    app.assert_database_has("tenants", json!({"id":first.output().trim(), "name":"Acme"}))
        .await;
    Ok(())
}

/// Real operator commits are independently discoverable, even with identical local role keys.
#[laravel::test(app = common::create)]
async fn only_the_operator_can_create_local_managers(_fixtures: Application) -> laravel::Result<()> {
    let manager = Account::verified().create().await?;
    let id = manager.id.to_string();
    let database = postgres::runtime_database().await?;
    // Match the deployment owner. The fixture superuser would bypass even forced RLS.
    let owner = PgPool::connect_with(database.clone()).await?;
    sqlx::raw_sql(include_str!("queries/provisioning_owner.sql"))
        .execute(&owner)
        .await?;
    let operator = postgres::runtime(operator(&database)).await?;
    let browser = postgres::application(&database).await?;
    let mut tenants = Vec::new();
    for _ in 0..2 {
        let result = operator
            .scope(async || operator.command_args(["tenants:create", "Acme", &id]).await)
            .await;
        tenants.push(result.assert_successful().output().trim().to_owned());
    }
    assert_ne!(tenants[0], tenants[1]);
    browser
        .scope(async || {
            let login = manager.sign_in(&browser).await?;
            let response = browser.get("/api/tenancies").with_cookies_from(&login).await;
            response.assert_ok().assert_json_count_at("data", 2);
            for tenant in tenants {
                response.assert_json_fragment(json!({"tenant":{"id":tenant,"name":"Acme"}}));
            }
            Ok::<_, laravel::Error>(())
        })
        .await?;

    for (role, password) in [("laravel_app", "web"), ("laravel_worker", "worker")] {
        let pool = PgPool::connect_with(database.clone().username(role).password(password)).await?;
        for sql in [
            "CALL assign_tenant_manager('x','y','z','key','name')",
            "CALL provision_tenant('x','name','y','z',localtimestamp)",
            "SET ROLE laravel_operator",
            "INSERT INTO tenants DEFAULT VALUES",
        ] {
            let error = sqlx::query(sql).execute(&pool).await.unwrap_err();
            assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some("42501"));
        }
    }
    Ok(())
}

/// Both rule endpoints, permission mappings and the exact recipient must be local.
#[laravel::test(app = common::create)]
async fn local_role_relationships_cannot_cross_tenants(_fixtures: Application) -> laravel::Result<()> {
    let account = Account::verified().create().await?.id;
    let TwoTenants { acme, globex } = TwoTenants::create().await?;
    let first = acme.join(account).await?.to_string();
    let second = globex.join(account).await?.to_string();
    let a = acme.id.to_string();
    let b = globex.id.to_string();

    let database = postgres::runtime_database().await?;
    let owner = PgPool::connect_with(database.clone()).await?;
    // Only this database grants table access, to exercise the policies as a non-owner.
    sqlx::raw_sql(
        "GRANT SELECT, INSERT, UPDATE ON tenant_roles, tenant_role_permissions,
        tenant_role_grant_rules, tenancy_roles TO laravel_app",
    )
    .execute(&owner)
    .await?;
    let pool = PgPool::connect_with(database.username("laravel_app").password("web")).await?;
    let mut connection = pool.acquire().await?;
    let forced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class WHERE relrowsecurity AND relforcerowsecurity
        AND oid IN ('tenant_roles'::regclass, 'tenant_role_permissions'::regclass,
                     'tenant_role_grant_rules'::regclass, 'tenancy_roles'::regclass)",
    )
    .fetch_one(&mut *connection)
    .await?;
    assert_eq!(forced, 4);

    let bind = "SELECT set_config('app.tenant_id', $1, true)";
    let counts = "SELECT (SELECT count(*) FROM tenant_roles), (SELECT count(*) FROM tenant_role_permissions),
        (SELECT count(*) FROM tenant_role_grant_rules), (SELECT count(*) FROM tenancy_roles)";
    for (tenant, recipient) in [(&a, &first), (&b, &second)] {
        let mut tx = connection.begin().await?;
        sqlx::query(bind).bind(tenant).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO tenant_roles VALUES ($1, 'same', 'Local')")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO tenant_role_permissions VALUES ($1, 'same', 'roles.manage')")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO tenant_role_grant_rules VALUES ($1, 'same', 'same')")
            .bind(tenant)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO tenancy_roles VALUES ($1, $2, 'same')")
            .bind(tenant)
            .bind(recipient)
            .execute(&mut *tx)
            .await?;
        let visible: (i64, i64, i64, i64) = sqlx::query_as(counts).fetch_one(&mut *tx).await?;
        assert_eq!(visible, (1, 1, 1, 1));
        if tenant == &b {
            sqlx::query("INSERT INTO tenant_roles VALUES ($1, 'foreign', 'Globex only')")
                .bind(tenant)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    }

    for (sql, value, code) in [
        ("INSERT INTO tenant_roles VALUES ($1, 'other', 'Other')", &b, "42501"),
        ("UPDATE tenant_roles SET tenant_id = $1", &b, "42501"),
        (
            "INSERT INTO tenant_role_permissions VALUES ($1, 'foreign', 'roles.manage')",
            &a,
            "23503",
        ),
        (
            "INSERT INTO tenant_role_grant_rules VALUES ($1, 'same', 'foreign')",
            &a,
            "23503",
        ),
        (
            "INSERT INTO tenant_role_grant_rules VALUES ($1, 'foreign', 'same')",
            &a,
            "23503",
        ),
        (
            "INSERT INTO tenancy_roles VALUES (current_setting('app.tenant_id'), $1, 'same')",
            &second,
            "23503",
        ),
        (
            "INSERT INTO tenancy_roles VALUES (current_setting('app.tenant_id'), $1, 'foreign')",
            &first,
            "23503",
        ),
    ] {
        let mut tx = connection.begin().await?;
        sqlx::query(bind).bind(&a).execute(&mut *tx).await?;
        let error = sqlx::query(sql).bind(value).execute(&mut *tx).await.unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().code().as_deref(),
            Some(code),
            "{sql}"
        );
        tx.rollback().await?;
    }
    let visible: (i64, i64, i64, i64) = sqlx::query_as(counts).fetch_one(&mut *connection).await?;
    assert_eq!(visible, (0, 0, 0, 0));
    Ok(())
}

/// Operator privileges do not make a foreign or mismatched recipient eligible.
#[laravel::test(app = common::create)]
async fn the_role_writer_checks_every_identity(_fixtures: Application) -> laravel::Result<()> {
    let alice = Account::verified().create().await?.id;
    let bob = Account::verified().create().await?.id;
    let TwoTenants { acme, globex } = TwoTenants::create().await?;
    let first = acme.join(alice).await?;
    let other = globex.join(alice).await?;
    let database = postgres::runtime_database().await?;
    let pool = PgPool::connect_with(operator(&database)).await?;
    let denied = sqlx::query("CALL assign_tenant_manager('x','y','z','key','name')")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(denied.as_database_error().unwrap().code().as_deref(), Some("42501"));

    // Exercise the private role writer with the same non-owner login in this test database only.
    let owner = PgPool::connect_with(database).await?;
    sqlx::query("GRANT EXECUTE ON PROCEDURE assign_tenant_manager(text,text,text,text,text) TO laravel_operator")
        .execute(&owner)
        .await?;
    for (tenant, recipient, user) in [
        (globex.id, other, alice),
        (acme.id, other, alice),
        (acme.id, first, bob),
    ] {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(acme.id.to_string())
            .execute(&mut *tx)
            .await?;
        let error = sqlx::query("CALL assign_tenant_manager($1, $2, $3, 'manager', 'Manager')")
            .bind(tenant.to_string())
            .bind(recipient.to_string())
            .bind(user.to_string())
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some("P0001"));
        tx.rollback().await?;
    }
    Ok(())
}
