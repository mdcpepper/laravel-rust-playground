//! Revocation after permit issuance while the protected write is waiting for a row lock.

use std::time::Duration;

use laravel::{db, http::StatusCode, str::Ulid, testing::prelude::*};
use sqlx::{Connection, PgConnection};

use crate::{
    ActingUser, GrantRoles, ManageRoles, Permit, Policy, UserPermissions, WritePermit, permit::Credential,
    testing::TestAccount,
};

use super::{ViewReport, reports_app};

/// Commit the actor's assignments so another session can revoke one of them.
async fn report_manager() -> laravel::Result<TestAccount> {
    let account = TestAccount::new();

    let mut writer = PgConnection::connect(&test_postgres::database_url().await?).await?;

    sqlx::query(
        "WITH actor AS (INSERT INTO users (id) VALUES ($1) RETURNING id)
         INSERT INTO user_roles (user_id, role)
         SELECT actor.id, roles.key FROM actor CROSS JOIN roles
         WHERE roles.key IN ('managers', 'grantors', 'auditors')",
    )
    .bind(account.id.to_string())
    .execute(&mut writer)
    .await?;

    Ok(account)
}

/// Hold the deletion open until the test connection is waiting on this exact writer.
/// Replacing the assignment creates a fresh row invisible to the waiting statement.
async fn revoke_while_locking<T>(actor: Ulid, replace: bool, write: impl Future<Output = T>) -> laravel::Result<T> {
    let mut writer = PgConnection::connect(&test_postgres::database_url().await?).await?;
    let mut change = writer.begin().await?;

    let removed = sqlx::query("DELETE FROM user_roles WHERE user_id = $1 AND role = 'managers'")
        .bind(actor.to_string())
        .execute(&mut *change)
        .await?;

    assert_eq!(removed.rows_affected(), 1);

    if replace {
        sqlx::query("INSERT INTO user_roles (user_id, role) VALUES ($1, 'managers')")
            .bind(actor.to_string())
            .execute(&mut *change)
            .await?;
    }

    let pid = db::query!("SELECT pg_backend_pid()").scalar::<i32>().await?;

    let commit_when_blocked = async {
        while !sqlx::query_scalar::<_, bool>("SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))")
            .bind(pid)
            .fetch_one(&mut *change)
            .await?
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        change.commit().await
    };

    let (result, committed) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(write, commit_when_blocked)
    })
    .await?;

    committed?;

    Ok(result)
}

/// The single-key endpoint must deny a lost grant and lock a replacement before writing.
#[laravel::test(app = reports_app)]
async fn role_creation_rechecks_a_concurrently_replaced_assignment(app: Application) -> laravel::Result<()> {
    for replace in [false, true] {
        let actor = report_manager().await?;

        let create = async {
            app.post("/api/roles")
                .acting_as(&actor)
                .json(json!({"key": "editors", "name": "Editors", "permissions": []}))
                .await
        };

        let response = revoke_while_locking(actor.id, replace, create).await?;

        if replace {
            response.assert_status(201);
            assert!(!grant_available(actor.id, "managers").await?);
            app.assert_database_has("roles", json!({"key": "editors"})).await;
        } else {
            response.assert_forbidden();
            app.assert_database_missing("roles", json!({"key": "editors"})).await;
        }
    }

    Ok(())
}

/// In this test host a report viewer can share access with another account.
struct ShareReport;

impl Policy for ShareReport {
    type Requires = <ViewReport as Policy>::Requires;
    type Input = Ulid;
    type Target = Ulid;

    fn authorize_target(_: &UserPermissions, recipient: Ulid) -> impl Future<Output = laravel::Result<Ulid>> + Send {
        std::future::ready(Ok(recipient))
    }
}

/// Revoke the preferred branch while the report writer tries to acquire it.
async fn share_during_revocation(permit: &Permit<ShareReport>, tx: &mut db::Transaction<'_>) -> laravel::Result<()> {
    let id = permit.actor_id()?;

    tx.scope(async |tx| Box::pin(revoke_while_locking(id, false, share(permit, tx))).await?)
        .await
}

/// Make the protected change through the same transaction that locked the report permit.
async fn share(permit: &Permit<ShareReport>, tx: &mut db::Transaction<'_>) -> laravel::Result<()> {
    let (tx, recipient) = WritePermit::lock(permit, tx).await?.into_parts()?;

    db::query!(
        tx,
        "INSERT INTO user_roles (user_id, role) VALUES ({recipient}, 'auditors')"
    )
    .insert()
    .await?;

    Ok(())
}

/// Check both rows of the surviving grant from an independent connection.
async fn grant_available(actor: Ulid, role: &'static str) -> laravel::Result<bool> {
    let external = db::default_connection()?.outside_transaction();

    let assignment = external
        .table("user_roles")
        .filter(db::col("user_id").eq(actor))
        .filter(db::col("role").eq(role))
        .lock_for_update()
        .skip_locked()
        .pluck::<String>("role")
        .await?;

    let mapping = external
        .table("role_permissions")
        .filter(db::col("role").eq(role))
        .lock_for_update()
        .skip_locked()
        .pluck::<String>("role")
        .await?;

    assert_eq!(assignment, mapping);

    Ok(!assignment.is_empty())
}

/// A session can switch branches after a partial lock, but must lock the alternative in full.
#[laravel::test(app = reports_app)]
async fn concurrent_revocation_locks_the_surviving_branch(app: Application) -> laravel::Result<()> {
    let manager = report_manager().await?;
    let recipient = TestAccount::persist().await?;

    ActingUser::in_request(manager, async |actor| {
        let permit = actor.permit::<ShareReport>(recipient.id).await?;
        let id = actor.user().id;

        let mut tx = db::begin().await?;

        share_during_revocation(&permit, &mut tx).await?;

        assert!(!grant_available(id, "auditors").await?);

        tx.scope(async |_| {
            app.assert_database_has("user_roles", json!({"user_id": recipient.id, "role": "auditors"}))
                .await;

            Ok(())
        })
        .await?;

        tx.rollback().await?;

        assert!(grant_available(id, "auditors").await?);

        Ok(())
    })
    .await
}

/// The actor retains an alternative but the issuing token cannot use it.
#[laravel::test(app = reports_app)]
async fn concurrent_revocation_cannot_expand_the_tokens_scopes(app: Application) -> laravel::Result<()> {
    let manager = report_manager().await?;
    let recipient = TestAccount::persist().await?;
    let scopes = vec![ManageRoles::PERMISSION, GrantRoles::PERMISSION];

    ActingUser::with_credential(manager, Credential::Bearer(scopes), async |actor| {
        let permit = actor.permit::<ShareReport>(recipient.id).await?;
        let id = actor.user().id;

        let mut tx = db::begin().await?;

        let denied = share_during_revocation(&permit, &mut tx).await;

        assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));
        assert!(grant_available(id, "auditors").await?);

        tx.commit().await?;

        app.assert_database_missing("user_roles", json!({"user_id": recipient.id}))
            .await;

        Ok(())
    })
    .await
}
