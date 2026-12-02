//! Feature coverage for account seeding and authenticated directory access.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "laravel::test moves the test body into an inner function without its doc comments"
)]

use app::seeders;
use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::testing::prelude::*;
use users::User;

/// Looks up the default account by email after running the application seeder.
#[laravel::test]
async fn the_default_seeder_creates_the_test_user(app: Application) -> laravel::Result<()> {
    app.seed(seeders::database).await;

    let user = User::query()
        .filter(User::email.eq("test@example.com"))
        .first_or_fail()
        .await?;
    assert_eq!(user.name, "Test User");

    Ok(())
}

/// Checks that a guest receives a 401 response without directory data.
#[laravel::test]
async fn guests_cannot_list_users(app: Application) {
    app.get("/api/users")
        .await
        .assert_unauthorized()
        .assert_json_missing_path("data");
}

/// Adds a session login route for exercising directory requests with real cookies.
fn app_with_login() -> Application {
    app::testing::configure()
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    auth.attempt("reader@example.com", &Password::from("password")).await?;
                    Ok(())
                });
            });
        })
        .create()
}

/// Reuses the session cookie from login to read two consecutive directory pages.
#[laravel::test(app = app_with_login)]
async fn signed_in_users_can_page_through_the_directory(app: Application) -> laravel::Result<()> {
    let reader = User::factory().create().email("reader@example.com").await?;
    User::factory().count(14).create().await?;
    let last = User::factory().create().await?;

    let login = app.post("/test/login").await;
    login.assert_ok();

    app.get("/api/users")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("total", 16)
        .assert_json_count_at("data", 15)
        .assert_json_path(
            "data.0",
            json!({ "id": reader.id, "name": reader.name, "email": reader.email }),
        );

    app.get("/api/users?page=2")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path(
            "data",
            json!([{ "id": last.id, "name": last.name, "email": last.email }]),
        );

    Ok(())
}
