//! Feature tests for listing users.

#[path = "../../../tests/support/accounts.rs"]
pub mod accounts;
mod support;

use std::sync::Arc;

use accounts::Account;
use laravel::{
    auth::Authenticatable, axum::http::Uri, db, http::StatusCode, prelude::route, str::Ulid, stream::TryStreamExt,
    testing::prelude::*,
};
#[path = "../../../tests/support/database_url.rs"]
mod connection;
use sqlx::{Connection, PgConnection};

use support::{REVOCATION_READER, assign_new_role, domain_app, revocation_app, with_actor};

use users::{ListUsers, ListUsersAction, http::handlers::Users};

/// A guest who tries to list users receives a 401 response without user data.
#[laravel::test(app = domain_app)]
async fn guests_cannot_list_users(app: Application) -> laravel::Result<()> {
    let url = route!(Users::index)?;

    assert_eq!(url.parse::<Uri>()?.path(), "/api/users");

    app.get(url)
        .await
        .assert_unauthorized()
        .assert_json_missing_path("data")
        .assert_json_missing_path("total");

    Ok(())
}

/// A roleless session cannot list users until the account receives a directory role.
#[laravel::test(app = domain_app)]
async fn users_without_roles_cannot_list_users(app: Application) -> laravel::Result<()> {
    let user = Account::verified().create().await?;
    let login = user.sign_in(&app).await?;

    app.assert_database_missing("user_roles", json!({ "user_id": user.id }))
        .await;

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data")
        .assert_json_missing_path("total");

    assign_custom_reader(user.id, "auditor").await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("total", 1)
        .assert_json_path(
            "data",
            json!([{ "id": user.id, "name": user.name, "email": user.email }]),
        );

    Ok(())
}

/// A role with no listing permission confers no access to the list.
#[laravel::test(app = domain_app)]
async fn role_membership_alone_does_not_grant_users_list(app: Application) -> laravel::Result<()> {
    let user = Account::verified().create().await?;

    assign_new_role(user.id, "reviewers").await?;
    let login = user.sign_in(&app).await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data")
        .assert_json_missing_path("total");

    Ok(())
}

/// Explicit permit requests see an assignment added during the same authenticated request.
#[laravel::test(app = domain_app)]
async fn a_new_grant_allows_the_actor_to_list_users_in_the_same_request(app: Application) -> laravel::Result<()> {
    let reader = Account::verified().create().await?;
    let login = reader.sign_in(&app).await?;

    with_actor(&app, &login, async move |app, actor| {
        assert_eq!(actor.user().auth_id(), reader.id);

        let denied = actor.permit::<ListUsers>(ListUsers { page: 2 }).await;
        assert_eq!(denied.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

        assign_custom_reader(actor.user().auth_id(), "auditor").await?;

        let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;
        let list = app.resolve::<ListUsersAction>().await;
        let mut tx = db::begin().await?;
        let page = list.execute(&permit, &mut tx).await?;

        assert_eq!(page.current_page(), 2);
        assert_eq!(page.total(), 1);

        Ok(())
    })
    .await
}

/// An invalid stored ID fails the page before any account data is returned.
#[laravel::test(app = domain_app)]
async fn listing_rejects_an_overflowing_stored_id(app: Application) -> laravel::Result<()> {
    let reader = Account::verified().create().await?;

    assign_custom_reader(reader.id, "auditor").await?;
    let login = reader.sign_in(&app).await?;

    let account = Account::verified().create().await?;

    db::table("users")
        .filter(db::col("id").eq(account.id))
        .update(db::values! { id: "80000000000000000000000000" })
        .await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_internal_server_error()
        .assert_json_missing_path("data")
        .assert_json_missing_path("total");

    Ok(())
}

/// Reuses the session cookie from login to read two consecutive pages of users.
#[laravel::test(app = domain_app)]
async fn a_custom_role_with_users_list_can_read_consecutive_pages(app: Application) -> laravel::Result<()> {
    let reader = Account::verified().email("reader@example.com").create().await?;
    let mut accounts = Account::create_verified(15).await?;

    assert!(reader.email_verified_at.is_some());
    assert_eq!(Account::by_email("reader@example.com").await?, reader);
    app.assert_database_empty("user_roles").await;
    app.assert_database_empty("sessions").await;

    assign_custom_reader(reader.id, "night-auditor").await?;
    let login = reader.sign_in(&app).await?;

    accounts.push(reader);
    accounts.sort_by_key(|account| account.id);

    let expected_users: Vec<_> = accounts
        .iter()
        .map(|user| json!({ "id": user.id.to_string(), "name": user.name, "email": user.email }))
        .collect();

    let (first_page, second_page) = expected_users.split_at(15);

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("total", 16)
        .assert_json_path("data", json!(first_page));

    app.get(route!(Users::index, page = 2)?)
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path("data", json!(second_page));

    Ok(())
}

/// Grants permission to list users through a newly created role.
async fn assign_custom_reader(user_id: Ulid, role: &str) -> laravel::Result<()> {
    assign_new_role(user_id, role).await?;

    db::table("role_permissions")
        .insert(db::values! { role: role, permission: ListUsers::PERMISSION.key() })
        .await?;

    Ok(())
}

/// A page opened at the end of the directory stays empty if an account arrives before polling.
#[laravel::test(app = domain_app)]
async fn an_empty_page_stays_empty_after_an_insert(app: Application) -> laravel::Result<()> {
    let reader = Account::verified().create().await?;

    assign_custom_reader(reader.id, "auditor").await?;
    Account::create_verified(14).await?;
    let login = reader.sign_in(&app).await?;

    with_actor(&app, &login, async move |app, actor| {
        let list = app.resolve::<ListUsersAction>().await;

        let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;

        db::transaction(async |tx| {
            let page = list.execute(&permit, tx).await?;

            assert_eq!(page.total(), 15);

            assert_eq!(
                format!("{page:?}"),
                "UsersPage { current_page: 2, per_page: 15, total: 15, .. }"
            );

            Account::verified().create().await?;

            let rows: Vec<_> = page.try_collect().await?;

            assert!(rows.is_empty());

            Ok(())
        })
        .await
    })
    .await
}

/// A directory permit can be used in its issuing request while the reader retains access.
#[laravel::test(app = domain_app)]
async fn directory_authority_belongs_to_the_authenticated_request(app: Application) -> laravel::Result<()> {
    let reader = Account::verified().create().await?;
    let other = Account::verified().create().await?;

    assign_custom_reader(reader.id, "auditor").await?;
    let reader_login = reader.sign_in(&app).await?;
    let other_login = other.sign_in(&app).await?;

    let (mut reader_actor, mut permit) = with_actor(&app, &reader_login, async move |app, actor| {
        let list_users = app.resolve::<ListUsersAction>().await;

        let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;

        let mut tx = db::begin().await?;

        assert_eq!(list_users.execute(&permit, &mut tx).await?.total(), 2);

        Ok((actor, permit))
    })
    .await?;

    let denied = Some(StatusCode::FORBIDDEN);
    assert_eq!(permit.target().err().map(|error| error.status()), denied);
    assert_eq!(
        reader_actor.permissions().await.err().map(|error| error.status()),
        denied
    );

    for (login, id) in [(&reader_login, reader.id), (&other_login, other.id)] {
        (reader_actor, permit) = with_actor(&app, login, async move |app, actor| {
            assert_eq!(actor.user().auth_id(), id);

            let list_users = app.resolve::<ListUsersAction>().await;
            let mut tx = db::begin().await?;

            assert_eq!(permit.target().err().map(|error| error.status()), denied);
            let result = list_users.execute(&permit, &mut tx).await;
            assert_eq!(result.err().map(|error| error.status()), denied);

            let result = reader_actor.permit::<ListUsers>(ListUsers { page: 1 }).await;
            assert_eq!(result.err().map(|error| error.status()), denied);

            Ok((reader_actor, permit))
        })
        .await?;
    }

    app.get(route!(Users::index)?)
        .with_cookies_from(&reader_login)
        .await
        .assert_ok();

    app.get(route!(Users::index)?)
        .with_cookies_from(&other_login)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data")
        .assert_json_missing_path("total");

    Ok(())
}

/// A catalog change that would fail permit issuance also fails an already approved read.
#[laravel::test(app = domain_app)]
async fn an_unknown_permission_after_issuance_fails_the_list_users_read(app: Application) -> laravel::Result<()> {
    let reader = Account::verified().create().await?;

    assign_custom_reader(reader.id, "auditor").await?;
    let login = reader.sign_in(&app).await?;

    with_actor(&app, &login, async move |app, actor| {
        let permit = actor.permit::<ListUsers>(ListUsers { page: 1 }).await?;

        db::table("permissions")
            .insert(db::values! { key: "unrecognized" })
            .await?;

        db::table("role_permissions")
            .insert(db::values! { role: "auditor", permission: "unrecognized" })
            .await?;

        let list_users = app.resolve::<ListUsersAction>().await;

        let mut tx = db::begin().await?;

        let result = list_users.execute(&permit, &mut tx).await;

        assert_eq!(
            result.err().map(|e| e.status()),
            Some(StatusCode::INTERNAL_SERVER_ERROR)
        );

        Ok(())
    })
    .await
}

/// Revoking the assignment or its permission lets an open page finish and denies the next read.
#[laravel::test(app = revocation_app)]
async fn revoking_users_list_allows_an_open_page_to_finish(app: Application) -> laravel::Result<()> {
    let reader = Account::by_email(REVOCATION_READER).await?;
    let login = Arc::new(reader.sign_in(&app).await?);
    let later_login = Arc::clone(&login);

    with_actor(&app, &login, async move |app, actor| {
        let list_users = app.resolve::<ListUsersAction>().await;

        let url = connection::database_url().await?;

        // A separate SQLx session can commit a revocation outside Laravel's per-test rollback.
        let mut writer = PgConnection::connect(&url).await?;

        sqlx::query("SET lock_timeout = '200ms'").execute(&mut writer).await?;

        for (grant, revoke, key) in [
            (
                "INSERT INTO user_roles (role, user_id) VALUES ('auditor', $1) ON CONFLICT DO NOTHING",
                "DELETE FROM user_roles WHERE role = 'auditor' AND user_id = $1",
                actor.user().auth_id().to_string(),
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

            let page = list_users.execute(&permit, &mut read).await?;

            assert_eq!(page.total(), 1);

            let revoked = sqlx::query(revoke).bind(&key).execute(&mut writer).await?;
            assert_eq!(revoked.rows_affected(), 1);

            let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;

            assert_eq!(ids, [reader.id]);
            read.rollback().await?;

            let mut later_read = db::begin().await?;

            let denied = list_users.execute(&permit, &mut later_read).await;

            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

            later_read.rollback().await?;

            app.get(route!(Users::index)?)
                .with_cookies_from(&later_login)
                .await
                .assert_forbidden()
                .assert_json_missing_path("total")
                .assert_json_missing_path("data");
        }

        Ok(())
    })
    .await
}
