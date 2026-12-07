//! Trusted console access to bootstrap and recover role management.

use laravel::{
    db::{
        self,
        sqlx::{self, Postgres},
    },
    prelude::route,
    str::ulid,
    testing::prelude::*,
};
use users::{
    User, UserFactory,
    http::handlers::{Users, sessions},
};

#[path = "support/inviters.rs"]
mod invite_fixtures;
#[path = "support/locks.rs"]
mod locks;
#[path = "support/postgres.rs"]
mod postgres;
#[path = "support/sessions.rs"]
mod session_fixtures;
use session_fixtures::session_app;

/// On a fresh install the first registrant gains only the authority the operator assigns.
#[laravel::test(app = session_app)]
async fn bootstrap_gives_a_roleless_registrant_only_management(app: Application) -> laravel::Result<()> {
    app.assert_database_empty("roles").await;
    app.assert_database_empty("users").await;

    let credentials = json!({"email":"reader@example.test", "password":UserFactory::PASSWORD});

    app.post("/api/register")
        .json(json!({"name":"Reader", "email":"reader@example.test", "password":UserFactory::PASSWORD}))
        .await
        .assert_status(201);

    let reader = User::query().first_or_fail().await?;
    assert!(reader.email_verified_at.is_none());

    app.assert_database_empty("user_roles").await;

    let session = app.post(route!(sessions::store)?).json(credentials).await;
    session.assert_authenticated_as(&reader);

    app.get("/api/roles")
        .with_cookies_from(&session)
        .await
        .assert_forbidden();

    app.command_args([
        "roles:bootstrap",
        "--",
        &reader.id.to_string(),
        "Ops.v2",
        "Policy editors",
    ])
    .await
    .assert_successful()
    .assert_error_output_contains(&format!("Assigned role Ops.v2 to account {}.", reader.id));

    app.assert_database_has("user_roles", json!({"user_id": reader.id, "role": "Ops.v2"}))
        .await;

    app.get("/api/roles")
        .with_cookies_from(&session)
        .await
        .assert_ok()
        .assert_exact_json(
            json!([{"key":"Ops.v2", "name":"Policy editors", "permissions":["roles.manage"], "grantable_roles":[]}]),
        );

    app.get(route!(Users::index)?)
        .with_cookies_from(&session)
        .await
        .assert_forbidden();

    app.post("/api/invitations")
        .with_cookies_from(&session)
        .json(json!({"name":"Guest", "email":"guest@example.test"}))
        .await
        .assert_forbidden();

    let other = User::factory().create().await?;

    app.post(format!("/api/users/{}/roles", other.id))
        .with_cookies_from(&session)
        .json(json!({"role":"Ops.v2"}))
        .await
        .assert_forbidden();

    app.assert_database_count("user_roles", 1).await;
    app.assert_database_empty("invitations").await;

    Ok(())
}

/// An overflowing ULID must never resolve to a different, valid account.
#[laravel::test]
async fn bootstrap_rejects_malformed_account_ids(app: Application) -> laravel::Result<()> {
    let reader = User::factory().create().await?;

    let mut overflow = reader.id.to_string();

    overflow.replace_range(..1, "8");

    for id in [overflow.as_str(), "not-an-id"] {
        app.command_args(["roles:bootstrap", id, "policy", "Policy"])
            .await
            .assert_failed()
            .assert_error_output_contains("ULID");
    }

    app.assert_database_empty("roles").await;
    app.assert_database_empty("user_roles").await;

    Ok(())
}

/// An account that removes its own `roles.manage` permission can recover access through bootstrap.
#[laravel::test]
async fn recovery_preserves_the_original_role_and_assignment(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    let id = user.id.to_string();

    app.command_args(["roles:bootstrap", &id, "original", "Original"])
        .await
        .assert_successful();

    app.patch("/api/roles/original")
        .acting_as(&user)
        .json(json!({"permissions":["users.invite", "users.list", "roles.grant"]}))
        .await
        .assert_ok();

    app.get(route!(Users::index)?).acting_as(&user).await.assert_ok();
    app.get("/api/permissions").acting_as(&user).await.assert_forbidden();

    app.command_args(["roles:bootstrap", &id, "original", "Hijacked"])
        .await
        .assert_failed()
        .assert_error_output_contains("already in use");

    app.get("/api/roles").acting_as(&user).await.assert_forbidden();

    app.command_args(["roles:bootstrap", &id, "recovered", "New editors"])
        .await
        .assert_successful();

    app.get("/api/roles")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_exact_json(json!([
            {"key":"original", "name":"Original", "permissions":["roles.grant", "users.invite", "users.list"], "grantable_roles":[]},
            {"key":"recovered", "name":"New editors", "permissions":["roles.manage"], "grantable_roles":[]}
        ]));

    app.assert_database_has("user_roles", json!({"user_id":id, "role":"original"}))
        .await;

    app.assert_database_has("user_roles", json!({"user_id":id, "role":"recovered"}))
        .await;

    Ok(())
}

/// An invitation reserves the account but leaves it ineligible until acceptance.
#[laravel::test]
async fn bootstrap_rejects_pending_and_missing_accounts(app: Application) -> laravel::Result<()> {
    let inviter = invite_fixtures::inviter().await?;

    app.post("/api/invitations")
        .acting_as(&inviter)
        .json(json!({"name":"Pending", "email":"pending@example.test"}))
        .await
        .assert_status(201);

    let pending = User::query()
        .filter(User::email.eq("pending@example.test"))
        .first_or_fail()
        .await?;

    for (id, reason) in [(pending.id, "pending invitation"), (ulid(), "does not exist")] {
        app.command_args(["roles:bootstrap", &id.to_string(), "editors", "Editors"])
            .await
            .assert_failed()
            .assert_error_output_contains(reason);

        app.assert_database_missing("user_roles", json!({"user_id":id})).await;
    }

    app.assert_database_missing("roles", json!({"key":"editors"})).await;

    app.assert_database_has("invitations", json!({"user_id":pending.id}))
        .await;

    Ok(())
}

/// The console applies the role editor's key and display name rules.
#[laravel::test]
async fn invalid_bootstrap_definitions_leave_the_catalog_empty(app: Application) -> laravel::Result<()> {
    let id = User::factory().create().await?.id.to_string();

    for (key, name, reason) in [
        ("bad/key", "Editors", "ASCII"),
        ("editors", " ", "display name"),
        ("editors", "Policy\nEditors", "control characters"),
    ] {
        app.command_args(["roles:bootstrap", &id, key, name])
            .await
            .assert_failed()
            .assert_error_output_contains(reason);
    }

    app.assert_database_empty("roles").await;
    app.assert_database_empty("user_roles").await;

    Ok(())
}

/// A failure of the final write rolls back both the role and the management permission.
#[laravel::test]
async fn a_failed_assignment_rolls_back_bootstrap(app: Application) -> laravel::Result<()> {
    let id = User::factory().create().await?.id.to_string();

    db::query!("ALTER TABLE user_roles ADD CONSTRAINT reject_assignment CHECK (false)")
        .unprepared()
        .await?;

    app.command_args(["roles:bootstrap", &id, "editors", "Editors"])
        .await
        .assert_failed()
        .assert_error_output_contains("reject_assignment");

    app.assert_database_empty("roles").await;
    app.assert_database_empty("role_permissions").await;
    app.assert_database_empty("user_roles").await;

    Ok(())
}

/// Both commands wait on their accounts. Only the winner of the key collision gains the role.
#[laravel::test]
async fn concurrent_bootstraps_cannot_share_a_new_role(_fixture: Application) -> laravel::Result<()> {
    let first = User::factory().create().await?.id.to_string();
    let second = User::factory().create().await?.id.to_string();

    let app = app::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", postgres::commit_fixtures().await?)
        .create();

    app.boot().await?;

    app.scope(async || {
        let pool = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

        let mut lock = pool.begin().await?;

        sqlx::query("SELECT id FROM users FOR NO KEY UPDATE")
            .execute(&mut *lock)
            .await?;

        let (a, b, released) = tokio::join!(
            app.command_args(["roles:bootstrap", &first, "policy", "First"]),
            app.command_args(["roles:bootstrap", &second, "policy", "Second"]),
            async {
                locks::wait_for_blocked_sessions(&pool, 2).await?;

                Ok::<_, laravel::Error>(lock.commit().await?)
            }
        );

        released?;

        let (success, collision, winner, name) = if a.exit_code() == 0 {
            (a, b, first, "First")
        } else {
            (b, a, second, "Second")
        };

        success.assert_successful();

        collision.assert_failed().assert_error_output_contains("already in use");

        app.assert_database_has("roles", json!({"key":"policy", "name":name}))
            .await;

        app.assert_database_has(
            "role_permissions",
            json!({"role":"policy", "permission":"roles.manage"}),
        )
        .await;

        app.assert_database_count("user_roles", 1).await;

        app.assert_database_has("user_roles", json!({"user_id":winner, "role":"policy"}))
            .await;

        Ok(())
    })
    .await
}
