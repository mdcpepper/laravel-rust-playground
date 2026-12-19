//! Scoped personal access tokens through the production API.

pub mod common;

use laravel::{
    db,
    prelude::route,
    str::Ulid,
    testing::{TestResponse, prelude::*},
};

use roles::GrantRoles;
use test_accounts::{Account, PASSWORD};
use users::{
    InviteUsers, ListUsers,
    http::handlers::{Users, sessions},
};

/// Browser token collection exposed by the application's HTTP API.
const PERSONAL_TOKENS: &str = "/api/tokens";

/// The owner signs in from a CLI and uses the returned credential without cookies.
#[laravel::test(app = common::create)]
async fn cli_token_lists_users_without_a_session(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;

    common::assign_role(&owner, "readers", &[ListUsers::PERMISSION, InviteUsers::PERMISSION]).await?;

    let issued = app
        .post("/api/credential-tokens")
        .header("sec-fetch-site", "cross-site")
        .json(json!({
            "email": owner.email.to_uppercase(),
            "password": PASSWORD,
            "scopes": ["users.list", "users.list"]
        }))
        .await;

    issued.assert_header_missing("set-cookie");

    let (id, token) = assert_reader_token(&issued, &owner).await?;

    app.get(route!(Users::index)?)
        .header("authorization", format!("Bearer {token}"))
        .await
        .assert_ok()
        .assert_dont_see(&token)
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

    app.get(route!(Users::index)?)
        .with_cookies_from(&issued)
        .await
        .assert_unauthorized();

    db::table("user_roles")
        .filter(db::col("user_id").eq(owner.id))
        .delete()
        .await?;

    app.get(route!(Users::index)?)
        .header("authorization", format!("Bearer {token}"))
        .await
        .assert_forbidden();

    let login = owner.sign_in(&app).await?;

    app.delete(format!("{PERSONAL_TOKENS}/{id}"))
        .with_cookies_from(&login)
        .await
        .assert_no_content();

    assert_no_stored_tokens(&app).await;

    app.get(route!(Users::index)?)
        .header("authorization", format!("Bearer {token}"))
        .await
        .assert_unauthorized();

    Ok(())
}

/// A real session manages its own tokens, including while another token remains active.
#[laravel::test(app = common::create)]
async fn tokens_are_scoped_and_independently_revocable(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;
    let other = Account::verified().create().await?;

    common::assign_role(&owner, "readers", &[ListUsers::PERMISSION]).await?;

    let login = owner.sign_in(&app).await?;

    app.post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .json(json!({"scopes":["users.list"]}))
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    app.post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .json(json!({"scopes":["users.list","unknown"]}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["scopes"]);

    for invalid in [json!({}), json!({"scopes":["unknown"]}), json!({"scopes":"users.list"})] {
        app.post(PERSONAL_TOKENS)
            .with_cookies_from(&login)
            .json(invalid)
            .await
            .assert_unprocessable();
    }

    assert_no_stored_tokens(&app).await;

    let empty = app
        .post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .json(json!({"scopes":[]}))
        .await;

    empty.assert_created();

    let limited = format!("Bearer {}", empty.json()["token"].as_str().unwrap());

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .await
        .assert_forbidden();

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .header("authorization", "Bearer invalid")
        .await
        .assert_unauthorized();

    app.post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .json(json!({"scopes":["users.list"]}))
        .await
        .assert_forbidden();

    app.assert_database_count("personal_access_tokens", 1).await;
    app.assert_database_empty("access_token_scopes").await;

    let foreign = app
        .post("/api/credential-tokens")
        .json(json!({"email":other.email,"password":PASSWORD,"scopes":["users.list"]}))
        .await;

    foreign.assert_created();

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .header(
            "authorization",
            format!("Bearer {}", foreign.json()["token"].as_str().unwrap()),
        )
        .await
        .assert_forbidden();

    let second = app
        .post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .json(json!({"scopes":["users.list", "users.list"]}))
        .await;

    let (second_id, second_token) = assert_reader_token(&second, &owner).await?;

    let path = format!("{PERSONAL_TOKENS}/{}", empty.json()["id"].as_str().unwrap());

    app.delete(&path)
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .await
        .assert_forbidden();

    app.delete(format!("{PERSONAL_TOKENS}/{second_id}"))
        .with_cookies_from(&other.sign_in(&app).await?)
        .await
        .assert_not_found();

    app.delete(&path)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    app.delete(&path).with_cookies_from(&login).await.assert_no_content();

    app.delete(&path).with_cookies_from(&login).await.assert_not_found();

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .header("authorization", &limited)
        .await
        .assert_unauthorized();

    app.get(route!(Users::index)?)
        .token(&second_token)
        .await
        .assert_ok()
        .assert_dont_see(&second_token);

    app.get(route!(Users::index)?)
        .with_cookies_from(&login)
        .await
        .assert_ok();

    Ok(())
}

/// Missing credentials and an invalid bearer header both prevent browser token writes.
#[laravel::test(app = common::create)]
async fn token_management_rejects_missing_or_invalid_credentials(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;
    let login = owner.sign_in(&app).await?;
    let scopes = json!({ "scopes": ["users.list"] });

    let issued = app.post(PERSONAL_TOKENS).with_cookies_from(&login).json(&scopes).await;
    issued.assert_created();

    let path = format!("{PERSONAL_TOKENS}/{}", issued.json()["id"].as_str().unwrap());

    app.post(PERSONAL_TOKENS).json(&scopes).await.assert_unauthorized();

    app.delete(&path).await.assert_unauthorized();

    app.post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .token("invalid")
        .json(scopes)
        .await
        .assert_unauthorized();

    app.delete(&path)
        .with_cookies_from(&login)
        .token("invalid")
        .await
        .assert_unauthorized();

    app.assert_database_count("personal_access_tokens", 1).await;

    app.assert_database_has(
        "access_token_scopes",
        json!({ "token_id": issued.json()["id"], "permission": "users.list" }),
    )
    .await;

    Ok(())
}

/// A stale stored scope fails authentication even when another scope grants access.
#[laravel::test(app = common::create)]
async fn an_undeclared_stored_scope_fails_the_entire_lookup(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;

    common::assign_role(&owner, "readers", &[ListUsers::PERMISSION]).await?;

    let login = owner.sign_in(&app).await?;

    let issued = app
        .post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .json(json!({"scopes":["users.list"]}))
        .await;

    issued.assert_created();

    let token = issued.json();
    let id = token["id"].as_str().unwrap();

    db::table("permissions").insert(db::values! { key: "unknown" }).await?;

    db::table("access_token_scopes")
        .insert(db::values! { token_id: id, permission: "unknown" })
        .await?;

    app.get(route!(Users::index)?)
        .token(token["token"].as_str().unwrap())
        .await
        .assert_internal_server_error();

    Ok(())
}

/// A declared scope missing from PostgreSQL fails the write after input validation.
#[laravel::test(app = common::create)]
async fn a_failed_scope_insert_leaves_no_token_or_scopes(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;

    let login = owner.sign_in(&app).await?;

    db::table("permissions")
        .filter(db::col("key").eq(ListUsers::PERMISSION.key()))
        .delete()
        .await?;

    let response = app
        .post(PERSONAL_TOKENS)
        .with_cookies_from(&login)
        .json(json!({ "scopes": ["users.invite", "users.list"] }))
        .await;

    response
        .assert_internal_server_error()
        .assert_json_missing_path("token");

    assert!(
        response.error().is_some_and(db::is_foreign_key_violation),
        "expected PostgreSQL to reject the missing permission"
    );

    assert_no_stored_tokens(&app).await;

    Ok(())
}

/// Checks that neither a token nor any of its scopes survived a failed write or revocation.
///
/// # Panics
///
/// Panics if either table contains rows.
async fn assert_no_stored_tokens(app: &Application) {
    app.assert_database_empty("personal_access_tokens").await;
    app.assert_database_empty("access_token_scopes").await;
}

/// Both issuance routes return the secret once and store its digest with one copy of the scope.
///
/// # Errors
///
/// Returns a token ID parsing error or a database lookup error.
///
/// # Panics
///
/// Panics if the response or stored credential differs from the issuance contract.
async fn assert_reader_token(issued: &TestResponse, owner: &Account) -> laravel::Result<(Ulid, String)> {
    issued.assert_created().assert_header("cache-control", "no-store");

    let body = issued.json();
    let id = body["id"].as_str().unwrap().parse::<Ulid>()?;
    let token = body["token"].as_str().unwrap();

    issued.assert_exact_json(json!({ "id": id, "token": token }));

    let user_id = owner.id;

    let digest_matches = db::query!(
        "SELECT digest = sha256(convert_to({token}, 'UTF8'))
         FROM personal_access_tokens WHERE id = {id} AND user_id = {user_id}"
    )
    .scalar::<bool>()
    .await?;

    assert_eq!(digest_matches, Some(true));

    let scopes = db::table("access_token_scopes")
        .filter(db::col("token_id").eq(id))
        .pluck::<String>("permission")
        .await?;

    assert_eq!(scopes, ["users.list"]);

    Ok((id, token.to_owned()))
}

/// Browserless credential failures share the session error and throttle.
#[laravel::test(app = common::create)]
async fn cli_attempts_share_the_sign_in_limit(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;

    let url = "/api/credential-tokens";

    app.freeze_time();

    let wrong = app
        .post(url)
        .json(json!({"email":owner.email,"password":format!(" {}",PASSWORD),"scopes":[]}))
        .await;

    wrong.assert_unprocessable().assert_invalid(&["email"]);

    let unknown = app
        .post(url)
        .json(json!({"email":"unknown@example.test","password":PASSWORD,"scopes":[]}))
        .await;

    assert_eq!(wrong.json(), unknown.json());

    app.post(url)
        .json(json!({"email":owner.email,"password":PASSWORD,"scopes":["unknown"]}))
        .await
        .assert_unprocessable()
        .assert_invalid(&["scopes"]);

    for _ in 3..10 {
        app.post(url).json(json!({})).await.assert_unprocessable();
    }

    app.post(url).json(json!({})).await.assert_status(429);

    app.post(route!(sessions::store)?)
        .json(json!({}))
        .await
        .assert_status(429);

    assert_no_stored_tokens(&app).await;

    Ok(())
}

/// The same invite-only token can rotate a plain invitation but cannot
/// rotate a code carrying staged assignments.
#[laravel::test(app = common::create)]
async fn role_bearing_resends_require_the_grant_scope(app: Application) -> laravel::Result<()> {
    let owner = Account::verified().create().await?;

    common::assign_role(&owner, "sponsors", &[InviteUsers::PERMISSION, GrantRoles::PERMISSION]).await?;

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
            .json(json!({"email":owner.email,"password":PASSWORD,"scopes":scopes}))
            .await;

        issued.assert_created();

        headers.push(format!("Bearer {}", issued.json()["token"].as_str().unwrap()));
    }

    let limited = headers.first().unwrap();

    let full = headers.last().unwrap();

    let plain = app
        .post("/api/invitations")
        .header("authorization", limited)
        .json(json!({"name":"Plain", "email":"plain@example.test"}))
        .await;

    plain.assert_created().assert_json_path("requested_roles", json!([]));

    app.post(format!(
        "/api/invitations/{}/resend",
        plain.json()["id"].as_str().unwrap()
    ))
    .header("authorization", limited)
    .await
    .assert_status(202);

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
        .json(json!({"email":"unknown@example.test","password":PASSWORD,"scopes":[]}))
        .await;

    app.post("/api/credential-tokens")
        .json(json!({"email":"pending@example.test","password":PASSWORD,"scopes":[]}))
        .await
        .assert_unprocessable()
        .assert_exact_json(unknown.json());

    Ok(())
}
