//! Staff creation through the application API.

use laravel::{db, testing::prelude::*};

use users::{User, UserFactory};

#[path = "support/login.rs"]
mod login;
use login::app_with_login;
#[path = "support/staff.rs"]
mod staff;
use staff::manager;

/// Only an authenticated creator may submit staff details.
#[laravel::test]
async fn staff_creation_checks_permission_before_validating_fields(app: Application) -> laravel::Result<()> {
    app.post("/api/staff").json(json!({})).await.assert_unauthorized();

    let employee = User::factory().create().await?;

    db::table("user_roles")
        .insert(db::values! { user_id: employee.id, role: "staff" })
        .await?;

    app.post("/api/staff")
        .acting_as(&employee)
        .json(json!({}))
        .await
        .assert_forbidden();

    Ok(())
}

/// A manager alone qualifies and every advertised role is assigned exactly once.
#[laravel::test]
async fn managers_create_unverified_staff_with_the_effective_roles(app: Application) -> laravel::Result<()> {
    let manager = manager().await?;

    for (i, (requested, expected)) in [
        (None, vec!["staff"]),
        (Some(json!([])), vec!["staff"]),
        (Some(json!(["staff", "staff"])), vec!["staff"]),
        (Some(json!(["manager"])), vec!["staff", "manager"]),
        (Some(json!(["manager", "staff", "manager"])), vec!["staff", "manager"]),
    ]
    .into_iter()
    .enumerate()
    {
        let email = format!("Reader{i}@example.test");

        let mut body = json!({ "name": "  Reader  ", "email": format!(" {email} ") });

        if let Some(roles) = requested {
            body["roles"] = roles;
        }

        let created = app.post("/api/staff").acting_as(&manager).json(body).await;

        created.assert_status(201);

        let invited = User::query().filter(User::email.eq(&email)).first_or_fail().await?;

        created.assert_exact_json(json!({ "id": invited.id, "name": "Reader", "email": email, "roles": expected }));

        assert!(invited.email_verified_at.is_none());

        let roles = db::table("user_roles")
            .filter(db::col("user_id").eq(invited.id))
            .order_by("role")
            .pluck::<String>("role")
            .await?;

        let mut expected = expected;

        expected.sort_unstable();

        assert_eq!(roles, expected);

        app.get("/api/users")
            .acting_as(&invited)
            .await
            .assert_ok()
            .assert_json_fragment(json!({"id": invited.id, "name": "Reader", "email": email}));
    }

    Ok(())
}

/// The same authenticated cookie works after creation and cross-site writes are rejected.
#[laravel::test(app = app_with_login)]
async fn creation_preserves_the_managers_session_and_leaves_the_invitee_unable_to_sign_in(
    app: Application,
) -> laravel::Result<()> {
    let manager = manager().await?;

    let login = app
        .post("/test/login")
        .json(json!({"email": manager.email, "password": UserFactory::PASSWORD}))
        .await;

    login.assert_ok();

    let body = json!({"name": "Recipient", "email": "recipient@example.test"});

    app.post("/api/staff")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(&body)
        .await
        .assert_status(419);

    let created = app.post("/api/staff").with_cookies_from(&login).json(&body).await;

    created.assert_status(201).assert_authenticated_as(&manager);

    app.post("/api/staff")
        .with_cookies_from(&created)
        .json(body)
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"])
        .assert_authenticated_as(&manager);

    app.post("/test/login")
        .json(json!({"email": "recipient@example.test", "password": "!"}))
        .await
        .assert_unprocessable()
        .assert_guest();

    app.assert_database_count("staff_invitations", 1).await;

    Ok(())
}

/// A name, email and optional list of supported roles are the only accepted fields.
#[laravel::test]
async fn staff_creation_reports_invalid_fields_without_creating_accounts(app: Application) -> laravel::Result<()> {
    let manager = manager().await?;

    for (key, value) in [
        ("name", json!("   ")),
        ("name", json!("First\0Last")),
        ("name", json!("界".repeat(256))),
        ("email", json!("invalid")),
        ("email", json!(format!("{}@example.test", "x".repeat(242)))),
        ("roles", json!(["manager", "owner"])),
        ("roles", json!("manager")),
        ("roles", json!(null)),
        ("password", json!(UserFactory::PASSWORD)),
        ("unknown", json!(null)),
    ] {
        let mut body = json!({"name":"Recipient", "email":"recipient@example.test"});

        body[key] = value;

        app.post("/api/staff")
            .acting_as(&manager)
            .json(body)
            .await
            .assert_unprocessable()
            .assert_invalid(&[key]);
    }

    app.assert_database_count("users", 1).await;
    app.assert_database_count("user_roles", 1).await;
    app.assert_database_count("staff_invitations", 0).await;

    Ok(())
}

/// A normalized collision with a public registration preserves its credentials and zero roles.
#[laravel::test(app = app_with_login)]
async fn staff_creation_cannot_replace_a_public_registrant(app: Application) -> laravel::Result<()> {
    let manager = manager().await?;

    app.post("/api/register")
        .json(json!({"name": "Reader", "email": "Reader@example.test", "password": UserFactory::PASSWORD}))
        .await
        .assert_status(201);

    app.post("/api/staff")
        .acting_as(&manager)
        .json(json!({"name": "Other", "email": " reader@EXAMPLE.test ", "roles": ["manager"]}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    app.assert_database_count("users", 2).await;
    app.assert_database_count("user_roles", 1).await;
    app.assert_database_count("staff_invitations", 0).await;

    app.post("/test/login")
        .json(json!({"email": "Reader@example.test", "password": UserFactory::PASSWORD}))
        .await
        .assert_ok();

    Ok(())
}
