//! Database-backed tests for the user directory service.

use laravel::stream::TryStreamExt;
use laravel::testing::prelude::*;
use users::{User, UsersService, UsersServiceProvider};

fn users_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(UsersServiceProvider::default());
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = users_app)]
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

#[laravel::test(app = users_app)]
async fn directory_rows_are_read_when_the_page_is_polled(app: Application) -> laravel::Result<()> {
    let original = User::factory().create().await?;
    let service = app.resolve::<UsersService>().await;
    let mut page = service.list_users(1).await?;
    assert_eq!(page.total(), 1);

    original.delete().await?;
    let replacement = User::factory().create().await?;

    assert_eq!(page.try_next().await?.map(|user| user.id), Some(replacement.id));
    assert!(page.try_next().await?.is_none(), "expected only the replacement user");
    Ok(())
}

#[laravel::test(app = users_app)]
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
    assert!(
        past_end.try_next().await?.is_none(),
        "expected an empty page past the end"
    );
    Ok(())
}
