//! Feature coverage for directory access.

#[path = "../../../tests/support/domain.rs"]
mod support;

use laravel::testing::prelude::*;
use roles::Role;
use support::{domain_app, with_roles};
use users::User;

/// Checks that a guest receives a 401 response without directory data.
#[laravel::test(app = domain_app)]
async fn guests_cannot_list_users(app: Application) {
    app.get("/api/users")
        .await
        .assert_unauthorized()
        .assert_json_missing_path("data");
}

/// A signed-in user with no role assignments has no directory access.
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

/// Staff membership alone grants no directory permission.
#[laravel::test(app = domain_app)]
async fn staff_without_list_users_cannot_list_users(app: Application) -> laravel::Result<()> {
    let staff = User::factory().create().await?;
    with_roles(&staff, &[Role::Staff]).await?;

    app.get("/api/users")
        .acting_as(&staff)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");
    Ok(())
}

/// The manager role grants the permission independently of staff membership.
#[laravel::test(app = domain_app)]
async fn managers_without_staff_membership_cannot_list_users(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().await?;
    with_roles(&manager, &[Role::Manager]).await?;

    app.get("/api/users")
        .acting_as(&manager)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data");
    Ok(())
}

/// Reuses the session cookie from login to read two consecutive directory pages.
#[laravel::test(app = domain_app)]
async fn staff_managers_can_page_through_the_directory(app: Application) -> laravel::Result<()> {
    let reader = User::factory().create().email("reader@example.com").await?;
    with_roles(&reader, &[Role::Staff, Role::Manager]).await?;
    let mut accounts = User::factory().count(15).create().await?;
    accounts.push(reader);
    accounts.sort_by_key(|account| account.id);
    let directory: Vec<_> = accounts
        .iter()
        .map(|user| json!({ "id": user.id.to_string(), "name": user.name, "email": user.email }))
        .collect();
    let (first_page, second_page) = directory.split_at(15);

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
