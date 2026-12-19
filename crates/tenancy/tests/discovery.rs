//! Discovery through the account, tenancy and role providers alone.

use laravel::{prelude::route, testing::prelude::*};

use roles::RolesServiceProvider;
use tenancy::TenancyServiceProvider;
use test_accounts::Account;
use test_tenancy::Tenant;
use users::{User, UsersServiceProvider, configure_session_auth};

/// The discovery route registered for the session guard.
type Tenancies = tenancy::http::handlers::Tenancies<User>;

/// Hosts the three domains without the application or its infrastructure.
fn create() -> Application {
    test_postgres::configure(Application::configure().for_testing(env!("CARGO_MANIFEST_DIR")))
        .with_providers(|providers| {
            providers.add(UsersServiceProvider::default());
            providers.add(TenancyServiceProvider::for_user::<User>());
            providers.add(RolesServiceProvider::for_user::<User>());
        })
        .with_auth(configure_session_auth)
        .with_env("SESSION_DRIVER", "database")
        .with_env("CACHE_STORE", "memory")
        .refresh_database()
        .create()
}

/// Duplicate display names stay distinct across pages and other accounts do not affect totals.
#[laravel::test(app = create)]
async fn discovery_pages_only_the_signed_in_accounts_tenancies(app: Application) -> laravel::Result<()> {
    let alice = Account::verified().create().await?;
    let bob = Account::verified().create().await?;

    Tenant::create("Private").await?.join(bob.id).await?;

    let mut expected = Vec::new();

    for _ in 0..16 {
        let tenant = Tenant::create("Acme").await?;
        let tenancy = tenant.join(alice.id).await?;
        expected.push((tenant.id, tenancy));
    }

    expected.sort_unstable();

    let entries: Vec<_> = expected
        .into_iter()
        .map(|(tenant, id)| json!({"id":id,"tenant":{"id":tenant,"name":"Acme"}}))
        .collect();

    let (first, last) = entries.split_at(15);
    let login = alice.sign_in(&app).await?;

    let response = app.get(route!(Tenancies::index)?).with_cookies_from(&login).await;

    response
        .assert_ok()
        .assert_header("cache-control", "no-store")
        .assert_json_path("data", json!(first))
        .assert_json_path("total", 16)
        .assert_json_path("per_page", 15)
        .assert_json_path("last_page", 2)
        .assert_json_path_where("next_page_url", |url: String| url.ends_with("/api/tenancies?page=2"));

    app.get(route!(Tenancies::index, page = 2)?)
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path("total", 16)
        .assert_json_path("data", json!(last));

    app.get(route!(Tenancies::index, page = 3)?)
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("total", 16)
        .assert_json_path("data", json!([]));

    Ok(())
}
