//! Tenancy discovery and isolation with restricted PostgreSQL credentials.

pub mod common;

use laravel::testing::prelude::*;
use sqlx::{Acquire, PgPool};

use common::postgres::{application, runtime_database};
use test_accounts::Account;
use test_tenancy::Tenant;

/// Overlapping access reveals only current tenancies of the verified session.
#[laravel::test(app = common::create)]
async fn discovery_follows_the_session_even_after_rejoining(_fixtures: Application) -> laravel::Result<()> {
    let TwoTenants { acme, globex } = TwoTenants::create().await?;

    let alice = Account::verified().create().await?;
    let bob = Account::unverified().create().await?;

    let old = acme.join(alice.id).await?;
    let other = globex.join(alice.id).await?;
    let bob_id = acme.join(bob.id).await?;

    acme.end(old).await?;
    let current = acme.join(alice.id).await?;

    assert_ne!(current, old);
    assert_ne!(current.to_string(), acme.id.to_string());

    let database = runtime_database().await?;

    // Laravel migrates as the fixture superuser. Exercise discovery under forced RLS as in deployment.
    let owner = PgPool::connect_with(database.clone()).await?;

    sqlx::raw_sql(
        "GRANT SELECT ON tenants, tenancies, active_users TO laravel_migrator;
         ALTER POLICY discover_account ON tenants TO laravel_migrator;
         ALTER POLICY discover_account ON tenancies TO laravel_migrator;
         ALTER PROCEDURE discover_tenancies(text, bigint, bigint) OWNER TO laravel_migrator;",
    )
    .execute(&owner)
    .await?;

    let app = application(&database).await?;

    app.scope(async || {
        let login = alice.sign_in(&app).await?;
        let response = app.get("/api/tenancies").with_cookies_from(&login).await;

        response
            .assert_ok()
            .assert_header("cache-control", "no-store")
            .assert_json_path("total", 2)
            .assert_json_count_at("data", 2)
            .assert_json_fragment(json!({"id":current,"tenant":{"id":acme.id,"name":"Acme"}}))
            .assert_json_fragment(json!({"id":other,"tenant":{"id":globex.id,"name":"Globex"}}))
            .assert_dont_see(&old.to_string())
            .assert_dont_see(&bob_id.to_string());

        let login = bob.sign_in(&app).await?;

        app.get(format!("/api/tenancies?user_id={}", alice.id))
            .header("tenant-id", globex.id.to_string())
            .with_cookies_from(&login)
            .await
            .assert_ok()
            .assert_json_path("total", 1)
            .assert_json_path("data", json!([{"id":bob_id,"tenant":{"id":acme.id,"name":"Acme"}}]));

        Ok::<_, laravel::Error>(())
    })
    .await
}

/// A bearer always takes precedence over the session. Even a valid token cannot discover tenants.
#[laravel::test(app = common::create)]
async fn discovery_rejects_guests_and_bearers(_fixtures: Application) -> laravel::Result<()> {
    let alice = Account::verified().create().await?;
    let bob = Account::verified().create().await?;

    let database = runtime_database().await?;
    let app = application(&database).await?;

    app.scope(async || {
        app.get("/api/tenancies").await.assert_unauthorized();

        let browser = alice.sign_in(&app).await?;
        let owner = bob.sign_in(&app).await?;

        let issued = app
            .post("/api/tokens")
            .with_cookies_from(&owner)
            .json(json!({"scopes":[]}))
            .await;

        let secret = issued.assert_created().json()["token"].as_str().unwrap().to_owned();
        let bearer = format!("Bearer {secret}");

        app.get("/api/tenancies")
            .header("authorization", &bearer)
            .await
            .assert_forbidden()
            .assert_json_missing_path("data");

        for (value, status) in [(bearer.as_str(), 403), ("Bearer invalid", 401), ("Basic invalid", 401)] {
            app.get("/api/tenancies")
                .with_cookies_from(&browser)
                .header("authorization", value)
                .await
                .assert_status(status)
                .assert_json_missing_path("data")
                .assert_json_missing_path("total");
        }

        Ok::<_, laravel::Error>(())
    })
    .await
}

/// The database preserves the identities of both parties and the period of access.
#[laravel::test(app = common::create)]
async fn tenancy_identity_is_immutable_and_references_are_enforced(_fixtures: Application) -> laravel::Result<()> {
    let TwoTenants { acme, globex } = TwoTenants::create().await?;
    let alice = Account::verified().create().await?;
    let tenancy = acme.join(alice.id).await?;

    let owner = PgPool::connect_with(runtime_database().await?).await?;
    let insert = "INSERT INTO tenancies(id, tenant_id, user_id) VALUES ($1, $2, $3)";
    let missing = laravel::str::ulid().to_string();

    for (tenant, user, code) in [
        (acme.id.to_string(), alice.id.to_string(), "23505"),
        (missing.clone(), alice.id.to_string(), "23503"),
        (globex.id.to_string(), missing, "23503"),
    ] {
        let error = sqlx::query(insert)
            .bind(laravel::str::ulid().to_string())
            .bind(tenant)
            .bind(user)
            .execute(&owner)
            .await
            .unwrap_err();

        assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some(code));
    }

    let error = sqlx::query("UPDATE tenancies SET tenant_id = $1 WHERE id = $2")
        .bind(globex.id.to_string())
        .bind(tenancy.to_string())
        .execute(&owner)
        .await
        .unwrap_err();

    assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some("23514"));

    sqlx::query("UPDATE tenancies SET ended_at = now() WHERE id = $1")
        .bind(tenancy.to_string())
        .execute(&owner)
        .await?;

    let error = sqlx::query("UPDATE tenancies SET ended_at = NULL WHERE id = $1")
        .bind(tenancy.to_string())
        .execute(&owner)
        .await
        .unwrap_err();

    assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some("23514"));

    Ok(())
}

/// A transaction-local selection limits unfiltered reads, including the roles view.
/// A missing selection on the same connection must hide both tenants.
#[laravel::test(app = common::create)]
async fn restricted_tenancy_queries_require_local_context(_fixtures: Application) -> laravel::Result<()> {
    let TwoTenants { acme, globex } = TwoTenants::create().await?;

    let alice = Account::verified().create().await?;
    let old = acme.join(alice.id).await?;

    acme.end(old).await?;

    let first = acme.join(alice.id).await?;
    let second = globex.join(alice.id).await?;

    let database = runtime_database().await?;
    let owner = PgPool::connect_with(database.clone()).await?;
    let pool = PgPool::connect_with(database.username("laravel_app").password("web")).await?;
    let mut connection = pool.acquire().await?;

    let forced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class WHERE oid IN ('tenants'::regclass, 'tenancies'::regclass)
         AND relrowsecurity AND relforcerowsecurity",
    )
    .fetch_one(&mut *connection)
    .await?;

    assert_eq!(forced, 2);

    // Give the probe direct access only in this database so the policies must contain it.
    sqlx::raw_sql(
        "GRANT SELECT ON tenants, tenancies TO laravel_app;
         GRANT INSERT, UPDATE (tenant_id) ON tenancies TO laravel_app;
         GRANT SELECT, UPDATE (eligible) ON role_grant_tenancies TO laravel_app;",
    )
    .execute(&owner)
    .await?;

    let error = sqlx::query("INSERT INTO tenancies(id, tenant_id, user_id) VALUES ($1, $2, $3)")
        .bind(laravel::str::ulid().to_string())
        .bind(acme.id.to_string())
        .bind(alice.id.to_string())
        .execute(&mut *connection)
        .await
        .unwrap_err();

    assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some("42501"));

    let visible = "SELECT (SELECT count(*) FROM tenants), (SELECT count(*) FROM tenancies),
                          (SELECT count(*) FROM role_grant_tenancies)";

    let counts = sqlx::query_as::<_, (i64, i64, i64)>(visible)
        .fetch_one(&mut *connection)
        .await?;

    assert_eq!(counts, (0, 0, 0));

    sqlx::query("SELECT set_config('app.discovery_account', $1, false)")
        .bind(alice.id.to_string())
        .execute(&mut *connection)
        .await?;

    for (tenant, current, count) in [(&acme, first, 2), (&globex, second, 1)] {
        let mut tx = connection.begin().await?;

        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant.id.to_string())
            .execute(&mut *tx)
            .await?;

        let counts = sqlx::query_as::<_, (i64, i64, i64)>(visible)
            .fetch_one(&mut *tx)
            .await?;

        assert_eq!(counts, (1, count, 1));

        let eligible: Vec<String> = sqlx::query_scalar("SELECT tenancy_id FROM role_grant_tenancies FOR SHARE")
            .fetch_all(&mut *tx)
            .await?;

        assert_eq!(eligible, [current.to_string()]);

        if tenant.id == acme.id {
            tx.commit().await?;
        } else {
            let error = sqlx::query("UPDATE tenancies SET tenant_id = $1")
                .bind(acme.id.to_string())
                .execute(&mut *tx)
                .await
                .unwrap_err();

            assert_eq!(error.as_database_error().unwrap().code().as_deref(), Some("42501"));

            tx.rollback().await?;
        }

        let counts = sqlx::query_as::<_, (i64, i64, i64)>(visible)
            .fetch_one(&mut *connection)
            .await?;

        assert_eq!(counts, (0, 0, 0));
    }

    Ok(())
}

/// Two independent organisations for tests with overlapping accounts.
#[derive(Debug)]
struct TwoTenants {
    /// The first organisation.
    acme: Tenant,

    /// The second organisation.
    globex: Tenant,
}

impl TwoTenants {
    /// Creates both organisations without establishing access.
    ///
    /// # Errors
    ///
    /// Returns a database error if either insertion fails.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for a ULID.
    async fn create() -> laravel::Result<Self> {
        Ok(Self {
            acme: Tenant::create("Acme").await?,
            globex: Tenant::create("Globex").await?,
        })
    }
}
