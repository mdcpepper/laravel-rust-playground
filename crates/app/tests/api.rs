//! Feature coverage for application API routing.

use laravel::{auth::Auth, db, hash::Password, testing::prelude::*};

use users::User;

/// Checks that the version in the JSON response matches the linked framework.
#[laravel::test]
async fn the_api_reports_laravels_version(app: Application) {
    app.get("/api/version")
        .await
        .assert_ok()
        .assert_json(json!({ "laravel": laravel::VERSION }));
}

/// The configured session guard authenticates requests to both domain providers.
#[laravel::test(app = app_with_login)]
async fn a_session_authenticates_requests_to_both_domain_providers(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().email("manager@example.com").await?;
    let recipient = User::factory().create().await?;

    db::table("roles")
        .insert(db::values! { key: "directory-reader" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "directory-reader", permission: roles::Permission::ListUsers.key() })
        .await?;

    for role in [roles::Role::Staff, roles::Role::Manager] {
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: role })
            .await?;
    }

    let grants = format!("/api/users/{}/roles", recipient.id);

    app.post(&grants)
        .json(json!({ "role": "staff" }))
        .await
        .assert_unauthorized();

    let login = app.post("/test/login").await;
    login.assert_ok();

    app.get("/api/users").with_cookies_from(&login).await.assert_ok();

    app.post(&grants)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({ "role": "manager" }))
        .await
        .assert_status(419);

    app.post(&grants)
        .with_cookies_from(&login)
        .json(json!({ "role": "directory-reader" }))
        .await
        .assert_status(201);

    app.post(&grants)
        .with_cookies_from(&login)
        .json(json!({ "role": "manager" }))
        .await
        .assert_status(201);

    app.get("/api/users").acting_as(&recipient).await.assert_ok();

    Ok(())
}

/// Adds a login route to exercise the session guard registered by the application.
fn app_with_login() -> Application {
    app::testing::configure()
        .with_env("SESSION_DRIVER", "database")
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/test/login", async |auth: Auth<User>| -> laravel::Result<()> {
                    auth.attempt("manager@example.com", &Password::from("password")).await?;
                    Ok(())
                });
            });
        })
        .create()
}
