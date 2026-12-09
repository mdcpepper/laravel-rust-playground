//! Role revocation with application sessions and pending invitations.

use laravel::{prelude::route, testing::prelude::*};
use roles::ManageRoles;
use users::{User, UserFactory, http::handlers::sessions};

#[path = "support/inviters.rs"]
mod invite_fixtures;
#[path = "support/sessions.rs"]
mod session_fixtures;

use invite_fixtures::{assign_role, inviter};
use session_fixtures::session_app;

/// The session retains `roles.manage` until the account revokes its last supporting assignment.
#[laravel::test(app = session_app)]
async fn self_revocation_updates_the_existing_session(app: Application) -> laravel::Result<()> {
    let actor = User::factory().create().await?;

    assign_role(&actor, "first", &[ManageRoles::PERMISSION]).await?;
    assign_role(&actor, "second", &[ManageRoles::PERMISSION]).await?;

    let login = app
        .post(route!(sessions::store)?)
        .json(json!({"email":actor.email, "password":UserFactory::PASSWORD}))
        .await;

    login.assert_no_content();

    let first = format!("/api/users/{}/roles/first", actor.id);
    let second = format!("/api/users/{}/roles/second", actor.id);

    app.delete(&first).await.assert_unauthorized();

    app.delete(&first)
        .with_cookies_from(&login)
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_status(403)
        .assert_header("X-CSRF-Error", "token-mismatch");

    app.assert_database_has("user_roles", json!({"user_id":actor.id, "role":"first"}))
        .await;

    app.delete(&first).with_cookies_from(&login).await.assert_no_content();

    app.get("/api/roles").with_cookies_from(&login).await.assert_ok();

    app.delete(&second).with_cookies_from(&login).await.assert_no_content();
    app.delete(&second).with_cookies_from(&login).await.assert_forbidden();

    app.get("/api/roles")
        .with_cookies_from(&login)
        .await
        .assert_forbidden()
        .assert_authenticated_as(&actor);

    app.assert_database_empty("user_roles").await;

    Ok(())
}

/// Removing an absent assignment from a pending account leaves its invitation live.
#[laravel::test]
async fn revocation_preserves_a_pending_invitation(app: Application) -> laravel::Result<()> {
    let inviter = inviter().await?;
    let actor = User::factory().create().await?;

    assign_role(&actor, "curators", &[ManageRoles::PERMISSION]).await?;

    let email = "pending@example.test";

    app.post("/api/invitations")
        .acting_as(&inviter)
        .json(json!({"name":"Recipient", "email":email}))
        .await
        .assert_created();

    let pending = User::query().filter(User::email.eq(email)).first_or_fail().await?;

    app.delete(format!("/api/users/{}/roles/recruiters", pending.id))
        .acting_as(&actor)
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
