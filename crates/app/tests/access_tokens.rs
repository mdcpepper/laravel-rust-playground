//! Scoped personal access tokens through the production API.

use ::roles::GrantRoles;
use laravel::{db, testing::prelude::*};
use users::{InviteUsers, ListUsers, User, UserFactory};

#[path = "support/roles.rs"]
mod roles;

/// The owner signs in from a CLI and uses the returned credential without cookies.
#[laravel::test]
async fn cli_token_lists_users_without_a_session(app: Application) -> laravel::Result<()> {
    let owner = User::factory().create().await?;

    roles::assign_role(&owner, "readers", &[ListUsers::PERMISSION, InviteUsers::PERMISSION]).await?;

    let issued = app
        .post("/api/credential-tokens")
        .header("sec-fetch-site", "cross-site")
        .json(json!({"email":owner.email.to_uppercase(),"password":UserFactory::PASSWORD,"scopes":["users.list"]}))
        .await;

    issued.assert_created().assert_header_missing("set-cookie");

    let token = issued.json()["token"].as_str().unwrap().to_owned();

    app.get("/api/users")
        .header("authorization", format!("Bearer {token}"))
        .await
        .assert_ok()
        .assert_header_missing("set-cookie");

    for body in [
        json!({}),
        json!({ "name": "Recipient", "email": "recipient@example.test" }),
    ] {
        app.post("/api/invitations")
            .header("authorization", format!("Bearer {token}"))
            .header("sec-fetch-site", "cross-site")
            .json(body)
            .await
            .assert_forbidden();
    }

    app.assert_database_count("users", 1).await;
    app.assert_database_empty("invitations").await;

    app.get("/api/users")
        .with_cookies_from(&issued)
        .await
        .assert_unauthorized();

    db::table("user_roles")
        .filter(db::col("user_id").eq(owner.id))
        .delete()
        .await?;

    app.get("/api/users")
        .header("authorization", format!("Bearer {token}"))
        .await
        .assert_forbidden();

    let id = issued.json()["id"].as_str().unwrap().to_owned();

    app.delete(format!("/api/tokens/{id}"))
        .acting_as(&owner)
        .await
        .assert_no_content();

    app.get("/api/users")
        .header("authorization", format!("Bearer {token}"))
        .await
        .assert_unauthorized();

    Ok(())
}

/// A real session manages its own tokens, including while another token remains active.
#[laravel::test]
async fn tokens_are_scoped_and_independently_revocable(app: Application) -> laravel::Result<()> {
    let owner = User::factory().create().await?;
    let other = User::factory().create().await?;

    roles::assign_role(&owner, "readers", &[ListUsers::PERMISSION]).await?;

    let login = app
        .post("/api/sessions")
        .json(json!({"email":owner.email,"password":UserFactory::PASSWORD}))
        .await;

    login.assert_no_content();

    app.post("/api/tokens")
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"scopes":["users.list"]}))
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    for invalid in [json!({}), json!({"scopes":["unknown"]}), json!({"scopes":"users.list"})] {
        app.post("/api/tokens")
            .with_cookies_from(&login)
            .json(invalid)
            .await
            .assert_unprocessable();
    }

    let empty = app
        .post("/api/tokens")
        .with_cookies_from(&login)
        .json(json!({"scopes":[]}))
        .await;

    empty.assert_created();

    let limited = format!("Bearer {}", empty.json()["token"].as_str().unwrap());

    app.get("/api/users")
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .await
        .assert_forbidden();

    app.get("/api/users")
        .with_cookies_from(&login)
        .header("authorization", "Bearer invalid")
        .await
        .assert_unauthorized();

    app.post("/api/tokens")
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .json(json!({"scopes":["users.list"]}))
        .await
        .assert_forbidden();

    let foreign = app
        .post("/api/credential-tokens")
        .json(json!({"email":other.email,"password":UserFactory::PASSWORD,"scopes":["users.list"]}))
        .await;

    foreign.assert_created();

    app.get("/api/users")
        .with_cookies_from(&login)
        .header(
            "authorization",
            format!("Bearer {}", foreign.json()["token"].as_str().unwrap()),
        )
        .await
        .assert_forbidden();

    let second = app
        .post("/api/tokens")
        .with_cookies_from(&login)
        .json(json!({"scopes":["users.list"]}))
        .await;

    second.assert_created();

    let path = format!("/api/tokens/{}", empty.json()["id"].as_str().unwrap());

    app.delete(&path)
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .await
        .assert_forbidden();

    let second_path = format!("/api/tokens/{}", second.json()["id"].as_str().unwrap());

    app.delete(second_path).acting_as(&other).await.assert_not_found();

    app.delete(&path)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    app.delete(&path).with_cookies_from(&login).await.assert_no_content();

    app.delete(&path).with_cookies_from(&login).await.assert_not_found();

    app.get("/api/users")
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .await
        .assert_unauthorized();

    app.get("/api/users")
        .header(
            "authorization",
            format!("Bearer {}", second.json()["token"].as_str().unwrap()),
        )
        .await
        .assert_ok();

    app.get("/api/users").with_cookies_from(&login).await.assert_ok();

    Ok(())
}

/// Browserless credential failures share the session error and throttle.
#[laravel::test]
async fn cli_attempts_share_the_sign_in_limit(app: Application) -> laravel::Result<()> {
    let owner = User::factory().create().await?;

    let url = "/api/credential-tokens";

    app.freeze_time();

    let wrong = app
        .post(url)
        .json(json!({"email":owner.email,"password":format!(" {}",UserFactory::PASSWORD),"scopes":[]}))
        .await;

    wrong.assert_unprocessable().assert_invalid(&["email"]);

    let unknown = app
        .post(url)
        .json(json!({"email":"unknown@example.test","password":UserFactory::PASSWORD,"scopes":[]}))
        .await;

    assert_eq!(wrong.json(), unknown.json());

    app.post(url)
        .json(json!({"email":owner.email,"password":UserFactory::PASSWORD,"scopes":["unknown"]}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["scopes"]);

    for _ in 3..10 {
        app.post(url).json(json!({})).await.assert_unprocessable();
    }

    app.post(url).json(json!({})).await.assert_status(429);

    app.post("/api/sessions").json(json!({})).await.assert_status(429);

    app.assert_database_empty("personal_access_tokens").await;

    Ok(())
}

/// Resending staged assignments needs the grant scope as well as invitation authority.
#[laravel::test]
async fn role_bearing_resends_require_the_grant_scope(app: Application) -> laravel::Result<()> {
    let owner = User::factory().create().await?;

    roles::assign_role(&owner, "sponsors", &[InviteUsers::PERMISSION, GrantRoles::PERMISSION]).await?;

    db::table("roles")
        .insert(db::values! {key:"reader", name:"Reader"})
        .await?;

    db::table("role_grant_rules")
        .insert(db::values! {source:"sponsors",target:"reader"})
        .await?;

    let mut headers = Vec::new();

    for scopes in [json!(["users.invite"]), json!(["users.invite", "roles.grant"])] {
        let issued = app
            .post("/api/credential-tokens")
            .json(json!({"email":owner.email,"password":UserFactory::PASSWORD,"scopes":scopes}))
            .await;

        issued.assert_created();

        headers.push(format!("Bearer {}", issued.json()["token"].as_str().unwrap()));
    }

    let limited = headers.first().unwrap();

    let full = headers.last().unwrap();

    let invited = app
        .post("/api/invitations")
        .header("authorization", full)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"name":"Pending", "email":"pending@example.test","roles":["reader"]}))
        .await;

    invited.assert_created().assert_header_missing("set-cookie");

    let path = format!("/api/invitations/{}/resend", invited.json()["id"].as_str().unwrap());

    app.post(&path)
        .header("authorization", limited)
        .await
        .assert_forbidden();

    app.post(&path).header("authorization", full).await.assert_status(202);

    let unknown = app
        .post("/api/credential-tokens")
        .json(json!({"email":"unknown@example.test","password":UserFactory::PASSWORD,"scopes":[]}))
        .await;

    app.post("/api/credential-tokens")
        .json(json!({"email":"pending@example.test","password":UserFactory::PASSWORD,"scopes":[]}))
        .await
        .assert_unprocessable()
        .assert_exact_json(unknown.json());

    Ok(())
}
