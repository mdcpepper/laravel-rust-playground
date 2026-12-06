//! Role revocation with application sessions and pending invitations.

use laravel::testing::prelude::*;
use roles::ManageRoles;
use users::{User, UserFactory};

#[path = "support/inviters.rs"]
mod invite_fixtures;
#[path = "support/login.rs"]
mod login;

use invite_fixtures::{assign_role, inviter};
use login::app_with_login;

/// A manager's session keeps its remaining sources of permission and loses access after the last removal.
#[laravel::test(app = app_with_login)]
async fn self_revocation_updates_the_existing_session(app: Application) -> laravel::Result<()> {
    let manager = User::factory().create().email("manager@example.com").await?;

    assign_role(&manager, "first", &[ManageRoles::PERMISSION]).await?;
    assign_role(&manager, "second", &[ManageRoles::PERMISSION]).await?;

    let login = app
        .post("/test/login")
        .json(json!({"email":manager.email, "password":UserFactory::PASSWORD}))
        .await;
    login.assert_ok();

    let first = format!("/api/users/{}/roles/first", manager.id);
    let second = format!("/api/users/{}/roles/second", manager.id);

    app.delete(&first).await.assert_unauthorized();

    app.delete(&first)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(419);

    app.assert_database_has("user_roles", json!({"user_id":manager.id, "role":"first"}))
        .await;

    app.delete(&first).with_cookies_from(&login).await.assert_no_content();

    app.get("/api/roles").with_cookies_from(&login).await.assert_ok();

    app.delete(&second).with_cookies_from(&login).await.assert_no_content();
    app.delete(&second).with_cookies_from(&login).await.assert_forbidden();

    app.get("/api/roles")
        .with_cookies_from(&login)
        .await
        .assert_forbidden()
        .assert_authenticated_as(&manager);

    app.assert_database_empty("user_roles").await;

    Ok(())
}

/// Removing an absent assignment from a pending account leaves its invitation live.
#[laravel::test]
async fn revocation_preserves_a_pending_invitation(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let manager = User::factory().create().await?;

    assign_role(&manager, "curators", &[ManageRoles::PERMISSION]).await?;

    let email = "pending@example.test";

    app.post("/api/invitations")
        .acting_as(&inviter)
        .json(json!({"name":"Recipient", "email":email}))
        .await
        .assert_created();

    let pending = User::query().filter(User::email.eq(email)).first_or_fail().await?;

    app.delete(format!("/api/users/{}/roles/recruiters", pending.id))
        .acting_as(&manager)
        .await
        .assert_no_content();

    app.assert_database_has(
        "invitations",
        json!({"user_id":pending.id,"inviter_id":inviter.id,"email":email}),
    )
    .await;

    app.assert_database_missing("user_roles", json!({"user_id":pending.id}))
        .await;

    Ok(())
}
