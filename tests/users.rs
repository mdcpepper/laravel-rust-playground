use app::seeders;
use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::testing::prelude::*;
use users::{User, UsersService};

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

#[laravel::test]
async fn the_users_service_lists_accounts_without_an_http_request(app: Application) -> laravel::Result<()> {
    let account = User::factory().create().await?;
    let service = app.resolve::<UsersService>().await;

    let users = service.list_users(1).await?;
    assert_eq!(users.total(), 1);
    assert!(matches!(users.items(), [user] if user.id == account.id
        && user.name.as_str() == account.name && user.email.as_str() == account.email));

    Ok(())
}

#[laravel::test]
async fn guests_cannot_list_users(app: Application) {
    app.get("/api/users")
        .await
        .assert_unauthorized()
        .assert_json_missing_path("data");
}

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
