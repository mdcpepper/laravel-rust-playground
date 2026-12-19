//! User invitations through the application API.

pub mod common;

use laravel::{db, hash::PasswordHash, model::FillValue, prelude::route, testing::prelude::*};

use roles::GrantRoles;
use test_accounts::{Account, PASSWORD};
use users::{
    AccountPassword, ListUsers,
    http::handlers::{Users, sessions},
};

use common::{assign_role, inviter, session_app};

/// Only an authenticated creator may invite another user.
#[laravel::test(app = common::create)]
async fn inviting_users_checks_permission_before_validating_fields(app: Application) -> laravel::Result<()> {
    let body = json!({"name":"Recipient", "email":"recipient@example.test", "roles":{"0":"auditor"}});

    app.post("/api/invitations").json(&body).await.assert_unauthorized();

    let caller = Account::verified().create().await?;

    app.post("/api/invitations")
        .with_cookies_from(&caller.sign_in(&app).await?)
        .json(&body)
        .await
        .assert_forbidden();

    app.assert_database_count("users", 1).await;
    app.assert_database_empty("invitations").await;
    app.assert_database_empty("user_roles").await;

    Ok(())
}

/// A malformed selection leaves the address available to the inviter for immediate reuse.
#[laravel::test(app = common::create)]
async fn inviting_users_requires_an_array_for_roles(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    let mut body = json!({"name":"Recipient", "email":"recipient@example.test"});

    for roles in [
        json!({}),
        json!({"0":"auditor"}),
        json!("auditor"),
        json!(42),
        json!(false),
        json!(null),
    ] {
        body["roles"] = roles;

        app.post("/api/invitations")
            .with_cookies_from(&login)
            .json(&body)
            .await
            .assert_unprocessable()
            .assert_invalid(&["roles"]);
    }

    app.assert_database_count("users", 1).await;
    app.assert_database_empty("invitations").await;
    app.assert_database_count("user_roles", 1).await;

    body["roles"] = json!([]);

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(body)
        .await
        .assert_status(201)
        .assert_json_path("requested_roles", json!([]));

    Ok(())
}

/// An empty selection does not require grant authority, even when another field is invalid.
#[laravel::test(app = common::create)]
async fn an_empty_role_selection_preserves_invitation_field_errors(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"email":"recipient@example.test", "name":" ", "roles":[]}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["name"])
        .assert_valid(&["roles"]);

    app.assert_database_count("users", 1).await;
    app.assert_database_empty("invitations").await;

    Ok(())
}

/// Omitted and empty roles create the same kind of pending account and queue its delivery.
#[laravel::test(app = common::create)]
async fn inviting_users_reserves_roleless_pending_accounts(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    for catalog in ["/api/roles", "/api/permissions", "/api/roles/grantable"] {
        app.get(catalog).await.assert_unauthorized();
        app.get(catalog).with_cookies_from(&login).await.assert_forbidden();
    }

    for (i, requested) in [None, Some(json!([]))].into_iter().enumerate() {
        let email = format!("Reader{i}@example.test");

        let mut body = json!({ "name": "  Reader  ", "email": format!(" {email} ") });

        if let Some(roles) = requested {
            body["roles"] = roles;
        }

        let created = app.post("/api/invitations").with_cookies_from(&login).json(body).await;
        let invited = Account::by_email(&email).await?;

        created
            .assert_status(201)
            .assert_exact_json(json!({ "id": invited.id, "name": "Reader", "email": email, "requested_roles": [] }));

        assert!(invited.invitation_accepted_at.is_none());
        assert!(invited.email_verified_at.is_none());

        app.assert_database_missing("user_roles", json!({ "user_id": invited.id }))
            .await;

        app.assert_database_has(
            "invitations",
            json!({ "user_id": invited.id, "inviter_id": inviter.id, "email": email }),
        )
        .await;
    }

    Ok(())
}

/// The inviter can stage targets supported by different assigned roles.
#[laravel::test(app = common::create)]
async fn issuing_an_invitation_stages_only_the_requested_roles(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    for role in ["west", "east"] {
        assign_role(&inviter, role, &[GrantRoles::PERMISSION]).await?;

        db::table("role_grant_rules")
            .insert(db::values! {source: role, target: role})
            .await?;
    }

    for malformed in [json!({}), json!({"0":"east"}), json!([123])] {
        app.post("/api/invitations")
            .with_cookies_from(&login)
            .json(json!({"name":"Recipient","email":"recipient@example.test","roles":malformed}))
            .await
            .assert_unprocessable()
            .assert_invalid(&["roles"]);
    }

    let created = app
        .post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"name":"Recipient", "email":"recipient@example.test", "roles":["west","east","west"]}))
        .await;

    created.assert_status(201);

    let recipient = Account::by_email("recipient@example.test").await?;

    created.assert_exact_json(json!({"id":recipient.id,"name":"Recipient","email":"recipient@example.test","requested_roles":["east","west"]}));

    app.assert_database_missing("user_roles", json!({"user_id":recipient.id}))
        .await;

    Ok(())
}

/// Creation preserves the inviter’s session and requires request-forgery protection.
#[laravel::test(app = session_app)]
async fn creation_preserves_the_inviters_session(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    let body = json!({"name": "Recipient", "email": "recipient@example.test"});

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(&body)
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    let created = app.post("/api/invitations").with_cookies_from(&login).json(&body).await;

    created.assert_status(201);
    inviter.assert_authenticated(&created);

    let rejected = app
        .post("/api/invitations")
        .with_cookies_from(&created)
        .json(json!({"name": "Replacement", "email": " RECIPIENT@Example.Test "}))
        .await;

    rejected.assert_unprocessable().assert_invalid(&["email"]);
    inviter.assert_authenticated(&rejected);

    app.assert_database_count("invitations", 1).await;

    app.assert_database_has(
        "users",
        json!({ "name": "Recipient", "email": "recipient@example.test", "invitation_accepted_at": null }),
    )
    .await;

    Ok(())
}

/// Authorized inviters receive field errors for malformed account details and unknown roles.
#[laravel::test(app = common::create)]
async fn inviting_users_reports_invalid_fields_without_creating_accounts(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    assign_role(&inviter, "sponsors", &[GrantRoles::PERMISSION]).await?;

    for (key, value) in [
        ("name", json!("   ")),
        ("name", json!("First\0Last")),
        ("name", json!("界".repeat(256))),
        ("email", json!("invalid")),
        ("email", json!(format!("{}@example.test", "x".repeat(242)))),
        ("roles", json!(["auditor"])),
        ("roles", json!(["invalid/key"])),
        ("roles", json!("auditor")),
        ("roles", json!(null)),
        ("password", json!(PASSWORD)),
        ("unknown", json!(null)),
        ("inviter_id", json!(inviter.id)),
    ] {
        let mut body = json!({"name":"Recipient", "email":"recipient@example.test"});

        body[key] = value;

        app.post("/api/invitations")
            .with_cookies_from(&login)
            .json(body)
            .await
            .assert_unprocessable()
            .assert_invalid(&[key]);
    }

    app.assert_database_count("users", 1).await;
    app.assert_database_count("user_roles", 2).await;
    app.assert_database_count("invitations", 0).await;

    Ok(())
}

/// A normalized collision with a public registration preserves its credentials and zero roles.
#[laravel::test(app = session_app)]
async fn inviting_users_cannot_replace_a_public_registrant(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    app.post("/api/register")
        .json(json!({"name": "Reader", "email": "Reader@example.test", "password": PASSWORD}))
        .await
        .assert_status(201);

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"name": "Other", "email": " reader@EXAMPLE.test "}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["email"]);

    app.assert_database_count("users", 2).await;
    app.assert_database_count("user_roles", 1).await;
    app.assert_database_count("invitations", 0).await;

    let reader = Account::by_email("Reader@example.test").await?;
    reader.sign_in(&app).await?;

    Ok(())
}

/// Pending accounts cannot use valid credentials, appear in pagination or receive direct role grants.
#[laravel::test(app = session_app)]
async fn pending_accounts_are_excluded_from_sign_in_listing_and_role_grants(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    assign_role(
        &inviter,
        "coordinators",
        &[ListUsers::PERMISSION, GrantRoles::PERMISSION],
    )
    .await?;

    db::table("role_grant_rules")
        .insert(db::values! {source: "coordinators", target: "coordinators"})
        .await?;

    const EMAIL: &str = "pending@example.test";

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({ "name": "Pending invitee", "email": EMAIL, "roles":["coordinators"] }))
        .await
        .assert_status(201);

    let pending = Account::by_email(EMAIL).await?;
    let password = FillValue::<PasswordHash>::fill(AccountPassword::from(PASSWORD)).await?;

    // Make the account eligible just long enough to obtain a genuine session.
    db::table("users")
        .filter(db::col("id").eq(pending.id))
        .update(db::values! { password: password, invitation_accepted_at: laravel::now().timestamp() })
        .await?;

    let old_session = pending.sign_in(&app).await?;

    db::table("users")
        .filter(db::col("id").eq(pending.id))
        .update(db::values! { invitation_accepted_at: None::<laravel::time::Timestamp> })
        .await?;

    app.get(route!(Users::index)?)
        .with_cookies_from(&old_session)
        .await
        .assert_unauthorized();

    let credentials = json!({ "email": EMAIL, "password": PASSWORD });
    let denied = app.post(route!(sessions::store)?).json(&credentials).await;
    denied.assert_unprocessable().assert_guest().assert_invalid(&["email"]);

    for (email, password) in [
        ("unknown@example.test", PASSWORD),
        ("unknown\0@example.test", PASSWORD),
        (inviter.email.as_str(), "incorrect password"),
    ] {
        app.post(route!(sessions::store)?)
            .json(json!({ "email": email, "password": password }))
            .await
            .assert_unprocessable()
            .assert_guest()
            .assert_exact_json(denied.json());
    }

    let registrant = Account::unverified().create().await?;

    let page = app.get(route!(Users::index)?).with_cookies_from(&login).await;

    page.assert_ok()
        .assert_json_path("total", 2)
        .assert_json_count_at("data", 2)
        .assert_json_fragment(json!({ "id": registrant.id, "name": registrant.name, "email": registrant.email }));

    for body in [json!({ "role": "coordinators" }), json!({})] {
        app.post(format!("/api/users/{}/roles", pending.id))
            .with_cookies_from(&login)
            .json(body)
            .await
            .assert_not_found();
    }

    app.assert_database_missing("user_roles", json!({ "user_id": pending.id }))
        .await;

    app.post(format!("/api/users/{}/roles", registrant.id))
        .with_cookies_from(&login)
        .json(json!({ "role": "coordinators" }))
        .await
        .assert_status(201);

    app.assert_database_has(
        "user_roles",
        json!({ "user_id": registrant.id, "role": "coordinators" }),
    )
    .await;

    Ok(())
}

/// A nonempty request checks grant authority and every direct target before account fields.
#[laravel::test(app = common::create)]
async fn forbidden_role_selections_create_nothing(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let login = inviter.sign_in(&app).await?;

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"roles":["missing"]}))
        .await
        .assert_forbidden();

    assign_role(&inviter, "source", &[GrantRoles::PERMISSION]).await?;

    for key in ["first", "second"] {
        db::table("roles").insert(db::values! {key: key, name: key}).await?;
    }

    db::table("role_permissions")
        .insert(db::values! {role:"first", permission:"roles.grant"})
        .await?;

    for (source, target) in [("source", "first"), ("first", "second"), ("recruiters", "second")] {
        db::table("role_grant_rules")
            .insert(db::values! {source:source, target:target})
            .await?;
    }

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"roles":["first","second"],"email":false}))
        .await
        .assert_forbidden();

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"roles":[{}, "second"]}))
        .await
        .assert_forbidden();

    let request = |roles: &[&str]| json!({"name":"Recipient", "email":"recipient@example.test", "roles":roles});

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(request(&["first", "second"]))
        .await
        .assert_forbidden();

    db::table("role_permissions")
        .filter(db::col("role").eq("recruiters"))
        .filter(db::col("permission").eq("users.invite"))
        .delete()
        .await?;

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(request(&["first"]))
        .await
        .assert_forbidden();

    app.assert_database_empty("invitations").await;
    app.assert_database_count("users", 1).await;
    app.assert_database_count("user_roles", 2).await;

    Ok(())
}
