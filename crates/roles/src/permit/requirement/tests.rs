//! Permission combinations at issuance and under PostgreSQL transaction locks.

use std::future;

use crate::testing::connection;
use sqlx::{Connection, PgConnection};

use laravel::{db, http::StatusCode, routing::Params, str::Ulid, testing::prelude::*};

use crate::{
    ActingUser, And, Authorized, GrantRoles, ManageRoles, Or, Permission, PermissionKey, PermissionRequirement, Permit,
    Policy, UserPermissions,
    permit::Credential,
    testing::{TestAccount, VIEW_REPORTS},
};

/// A report accessible to role managers with grant authority or holders of a dedicated reporting key.
#[derive(Debug)]
struct ViewReport;

impl PermissionKey for ViewReport {
    const PERMISSION: Permission = VIEW_REPORTS;
}

impl Policy for ViewReport {
    // The manager branch repeats a key to exercise deduplication in the batch lock.
    type Requires = Or<And<ManageRoles, And<GrantRoles, ManageRoles>>, Self>;
    type Input = laravel::Result<Params<Ulid>>;
    type Target = Ulid;

    fn authorize_target(_: &UserPermissions, input: Self::Input) -> impl Future<Output = laravel::Result<Ulid>> + Send {
        future::ready(input.map(|Params(id)| id))
    }
}

/// Both groupings respect their parentheses for every combination of the three keys.
#[test]
fn nested_requirements_respect_grouping() {
    type Both = And<ManageRoles, Or<GrantRoles, ViewReport>>;
    type Either = Or<And<ManageRoles, GrantRoles>, ViewReport>;

    for manage in [false, true] {
        for grant in [false, true] {
            for report in [false, true] {
                let held: Vec<_> = [
                    (manage, ManageRoles::PERMISSION),
                    (grant, GrantRoles::PERMISSION),
                    (report, VIEW_REPORTS),
                ]
                .into_iter()
                .filter_map(|(has, key)| has.then_some(key))
                .collect();

                assert_eq!(
                    Both::RULE.supporting_keys(Some(&held)).is_some(),
                    manage && (grant || report)
                );

                assert_eq!(
                    Either::RULE.supporting_keys(Some(&held)).is_some(),
                    (manage && grant) || report
                );
            }
        }
    }
}

/// Commits permission mappings so another connection can probe their row locks.
#[db::seeder]
async fn report_roles() -> laravel::Result<()> {
    db::table("permissions")
        .insert(db::values! { key: VIEW_REPORTS.key() })
        .await?;

    for (role, key) in [
        ("managers", ManageRoles::PERMISSION),
        ("grantors", GrantRoles::PERMISSION),
        ("auditors", VIEW_REPORTS),
    ] {
        db::table("roles").insert(db::values! { key: role, name: role }).await?;

        db::table("role_permissions")
            .insert(db::values! { role: role, permission: key.key() })
            .await?;
    }

    Ok(())
}

/// Hosts the report policy on the same request extractor as package routes.
fn reports_app() -> laravel::Application {
    crate::testing::configure()
        .with_routing(|routes, _| {
            routes.api(|route| {
                route
                    .get("/reports/{id}", async |_: Authorized<TestAccount, ViewReport>| {})
                    .middleware(crate::api_credentials::<TestAccount>());
            });
        })
        .seed_once(report_roles)
        .create()
}

/// Rechecks the retained target and verifies which mappings a concurrent writer could still change.
async fn check_report_locks(permit: &Permit<ViewReport>, target: Ulid, unlocked: &[&str]) -> laravel::Result<()> {
    let url = connection::database_url().await?;
    let mut tx = db::begin().await?;

    assert_eq!(*permit.require_in(&mut tx).await?, target);
    assert_eq!(*permit.lock_in(&mut tx).await?, target);

    let mut writer = PgConnection::connect(&url).await?;

    let available =
        sqlx::query_scalar::<_, String>("SELECT role FROM role_permissions ORDER BY role FOR UPDATE SKIP LOCKED")
            .fetch_all(&mut writer)
            .await?;

    assert_eq!(available, unlocked);

    tx.rollback().await
}

/// Losing one side of the conjunction allows a different branch only while its grant exists.
#[laravel::test(app = reports_app)]
async fn compound_permits_recheck_and_lock_a_current_branch(app: Application) -> laravel::Result<()> {
    let account = TestAccount::persist().await?;

    db::table("user_roles")
        .insert(db::values! { user_id: account.id, role: "managers" })
        .await?;

    app.get("/api/reports/invalid")
        .acting_as(&account)
        .await
        .assert_forbidden();

    db::table("user_roles")
        .insert(db::values! { user_id: account.id, role: "grantors" })
        .await?;

    let target = laravel::str::ulid();

    app.get(format!("/api/reports/{target}"))
        .acting_as(&account)
        .await
        .assert_ok();

    ActingUser::in_request(account, async |actor| {
        let permit = actor.permit::<ViewReport>(Ok(Params(target))).await?;

        db::table("user_roles")
            .insert(db::values! { user_id: actor.user().id, role: "auditors" })
            .await?;

        check_report_locks(&permit, target, &["auditors"]).await?;

        db::table("user_roles")
            .filter(db::col("role").eq("grantors"))
            .delete()
            .await?;

        check_report_locks(&permit, target, &["grantors", "managers"]).await?;

        actor.permit::<ViewReport>(Ok(Params(target))).await?;

        db::table("user_roles")
            .filter(db::col("role").eq("auditors"))
            .delete()
            .await?;

        let mut tx = db::begin().await?;

        assert_eq!(
            permit.require_in(&mut tx).await.err().map(|e| e.status()),
            Some(StatusCode::FORBIDDEN)
        );

        assert_eq!(
            permit.lock_in(&mut tx).await.err().map(|e| e.status()),
            Some(StatusCode::FORBIDDEN)
        );

        tx.rollback().await
    })
    .await
}

/// A refreshed account snapshot cannot authorize a branch outside the token's scopes.
#[laravel::test(app = reports_app)]
async fn scoped_compound_permit_rejects_an_unscoped_alternative(_app: Application) -> laravel::Result<()> {
    let account = TestAccount::persist().await?;
    for role in ["managers", "grantors", "auditors"] {
        db::table("user_roles")
            .insert(db::values! { user_id: account.id, role: role })
            .await?;
    }

    let scopes = vec![ManageRoles::PERMISSION, GrantRoles::PERMISSION];
    ActingUser::with_credential(account, Credential::Bearer(scopes), async |actor| {
        let target = laravel::str::ulid();
        let permit = actor.permit::<ViewReport>(Ok(Params(target))).await?;

        db::table("user_roles")
            .filter(db::col("user_id").eq(actor.user().id))
            .filter(db::col("role").eq("grantors"))
            .delete()
            .await?;

        let denied = Some(StatusCode::FORBIDDEN);
        assert_eq!(
            actor
                .permit::<ViewReport>(Ok(Params(target)))
                .await
                .err()
                .map(|e| e.status()),
            denied
        );

        let mut tx = db::begin().await?;
        assert_eq!(permit.require_in(&mut tx).await.err().map(|e| e.status()), denied);
        assert_eq!(permit.lock_in(&mut tx).await.err().map(|e| e.status()), denied);
        tx.rollback().await
    })
    .await
}
