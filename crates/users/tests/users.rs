//! Feature tests for listing users.

mod support;

use laravel::{db, http::StatusCode, stream::TryStreamExt, testing::prelude::*};
use sqlx::{Connection, PgConnection, Postgres};

use support::{acting_user, assign_role, domain_app, revocation_app};

use users::{ListUsers, User, UsersService};

/// A guest who tries to list users receives a 401 response without user data.
#[laravel::test(app = domain_app)]
async fn guests_cannot_list_users(app: Application) {
    app.get("/api/users")
        .await
        .assert_unauthorized()
        .assert_json_missing_path("data");
}

/// A signed-in user with no role assignments cannot list users.
#[laravel::test(app = domain_app)]
async fn users_without_roles_cannot_list_users(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;

    app.assert_database_missing("user_roles", json!({ "user_id": user.id }))
        .await;

    app.get("/api/users")
        .acting_as(&user)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");

    Ok(())
}

/// Installing the packages leaves the staff listing grant to the host application.
#[laravel::test(app = domain_app)]
async fn staff_membership_alone_does_not_grant_access_in_a_package_host(app: Application) -> laravel::Result<()> {
    let staff = User::factory().create().await?;

    assign_role(&staff, "staff").await?;

    app.get("/api/users")
        .acting_as(&staff)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");

    Ok(())
}

/// A manager needs a separate permission to list users.
#[laravel::test(app = domain_app)]
async fn managers_without_staff_membership_cannot_list_users(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().await?;

    assign_role(&manager, "manager").await?;

    app.get("/api/users")
        .acting_as(&manager)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");

    Ok(())
}

/// Reuses the session cookie from login to read two consecutive pages of users.
#[laravel::test(app = domain_app)]
async fn a_custom_role_with_users_list_can_read_consecutive_pages(app: Application) -> laravel::Result<()> {
    let reader = User::factory().create().email("reader@example.com").await?;

    assign_custom_reader(&reader, "night-auditor").await?;

    let mut accounts = User::factory().count(15).create().await?;

    accounts.push(reader);
    accounts.sort_by_key(|account| account.id);

    let expected_users: Vec<_> = accounts
        .iter()
        .map(|user| json!({ "id": user.id.to_string(), "name": user.name, "email": user.email }))
        .collect();

    let (first_page, second_page) = expected_users.split_at(15);

    let login = app.post("/test/login").await;

    login.assert_ok();

    app.get("/api/users")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("total", 16)
        .assert_json_path("data", json!(first_page));

    app.get("/api/users?page=2")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path("data", json!(second_page));

    Ok(())
}

/// Grants permission to list users through a newly created role.
async fn assign_custom_reader(user: &User, role: &str) -> laravel::Result<()> {
    db::table("roles").insert(db::values! { key: role }).await?;

    db::table("role_permissions")
        .insert(db::values! { role: role, permission: ListUsers::PERMISSION.key() })
        .await?;

    db::table("user_roles")
        .insert(db::values! { user_id: user.id, role: role })
        .await?;

    Ok(())
}

/// A catalog change that would fail permit issuance also fails an already approved read.
#[laravel::test(app = domain_app)]
async fn an_unknown_permission_after_issuance_fails_the_list_users_read(app: Application) -> laravel::Result<()> {
    let reader = User::factory().create().await?;

    assign_custom_reader(&reader, "auditor").await?;

    let permit = acting_user(&app, &reader)
        .await?
        .permit::<ListUsers>(ListUsers { page: 1 })
        .await?;

    db::table("permissions")
        .insert(db::values! { key: "unrecognized" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "auditor", permission: "unrecognized" })
        .await?;

    let service = app.resolve::<UsersService>().await;

    let mut tx = db::begin().await?;

    let result = service.list_users(&permit, &mut tx).await;

    assert_eq!(
        result.err().map(|e| e.status()),
        Some(StatusCode::INTERNAL_SERVER_ERROR)
    );

    Ok(())
}

/// Revoking the assignment or its permission lets an open page finish and denies the next read.
#[laravel::test(app = revocation_app)]
async fn revoking_users_list_allows_an_open_page_to_finish(app: Application) -> laravel::Result<()> {
    let reader = User::query().first_or_fail().await?;

    let actor = acting_user(&app, &reader).await?;

    let service = app.resolve::<UsersService>().await;

    let pool = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

    // A separate SQLx session can commit a revocation outside Laravel's per-test rollback.
    let mut writer = PgConnection::connect_with(&pool.connect_options()).await?;

    sqlx::query("SET lock_timeout = '200ms'").execute(&mut writer).await?;

    for (grant, revoke, key) in [
        (
            "INSERT INTO user_roles (role, user_id) VALUES ('auditor', $1) ON CONFLICT DO NOTHING",
            "DELETE FROM user_roles WHERE role = 'auditor' AND user_id = $1",
            reader.id.to_string(),
        ),
        (
            "INSERT INTO role_permissions (role, permission) VALUES ('archivist', $1) ON CONFLICT DO NOTHING",
            "DELETE FROM role_permissions WHERE role = 'archivist' AND permission = $1",
            ListUsers::PERMISSION.key().to_owned(),
        ),
    ] {
        sqlx::query(grant).bind(&key).execute(&mut writer).await?;

        let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;

        let mut read = db::begin().await?;

        let page = service.list_users(&permit, &mut read).await?;

        assert_eq!(page.total(), 1);

        let revoked = sqlx::query(revoke).bind(&key).execute(&mut writer).await?;
        assert_eq!(revoked.rows_affected(), 1);

        let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;

        assert_eq!(ids, [reader.id]);
        read.rollback().await?;

        let mut later_read = db::begin().await?;

        let denied = service.list_users(&permit, &mut later_read).await;

        assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

        later_read.rollback().await?;

        app.get("/api/users")
            .acting_as(&reader)
            .await
            .assert_forbidden()
            .assert_json_missing_path("total")
            .assert_json_missing_path("data");
    }

    Ok(())
}
