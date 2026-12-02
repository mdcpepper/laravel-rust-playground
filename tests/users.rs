use app::seeders;
use laravel::auth::Auth;
use laravel::hash::Password;
use laravel::stream::TryStreamExt;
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
    User::factory().count(15).create().await?;
    let first = User::factory().create().await?;
    let second = User::factory().create().await?;
    let service = app.resolve::<UsersService>().await;

    let mut page = service.list_users(2).await?;
    assert_eq!(page.current_page(), 2);
    assert_eq!(page.per_page(), 15);
    assert_eq!(page.total(), 17);

    let mut accounts = Vec::new();
    while let Some(user) = page.try_next().await? {
        accounts.push((user.id, String::from(user.name), String::from(user.email)));
    }
    assert_eq!(
        accounts,
        [
            (first.id, first.name, first.email),
            (second.id, second.name, second.email)
        ]
    );

    Ok(())
}

#[laravel::test]
async fn directory_rows_are_read_when_the_page_is_polled(app: Application) -> laravel::Result<()> {
    let original = User::factory().create().await?;
    let service = app.resolve::<UsersService>().await;
    let mut page = service.list_users(1).await?;
    assert_eq!(page.total(), 1);

    original.delete().await?;
    let replacement = User::factory().create().await?;

    assert_eq!(page.try_next().await?.map(|user| user.id), Some(replacement.id));
    assert!(page.try_next().await?.is_none());
    Ok(())
}

#[laravel::test]
async fn out_of_range_page_numbers_keep_the_directory_pagination_bounds(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let service = app.resolve::<UsersService>().await;

    let mut first = service.list_users(0).await?;
    assert_eq!(first.current_page(), 1);
    assert_eq!(first.try_next().await?.map(|row| row.id), Some(user.id));
    drop(first);

    let mut past_end = service.list_users(u64::MAX).await?;
    assert_eq!(past_end.current_page(), u64::from(u32::MAX));
    assert_eq!(past_end.total(), 1);
    assert!(past_end.try_next().await?.is_none());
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
