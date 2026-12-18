//! Role revocation through the package HTTP routes.

use laravel::{db, testing::prelude::*};

use crate::common::{
    self, TestAccount, account_with_role_management, allow_role_grants, assert_management_grant_locked, assign_role,
    seeded_account,
};

/// Retrying a removal leaves the role definition and its other holder intact.
#[laravel::test(app = common::locking_app)]
async fn revocation_removes_only_the_target_assignment(app: Application) -> laravel::Result<()> {
    let actor = seeded_account().await?;

    let recipient = TestAccount::persist().await?;

    assign_role(&recipient, "curators").await?;

    db::table("roles")
        .insert(db::values! {key:"delegates", name:"Delegates"})
        .await?;

    allow_role_grants("delegates").await?;

    db::table("role_grant_rules")
        .insert(db::values! {source:"delegates",target:"curators"})
        .await?;

    assign_role(&recipient, "delegates").await?;

    let catalog = app.get("/api/roles").acting_as(&actor).await.assert_ok().json();

    let url = format!("/api/users/{}/roles/curators", recipient.id);

    for _ in 0..2 {
        app.delete(&url).acting_as(&actor).await.assert_no_content();
    }

    app.assert_database_missing("user_roles", json!({"user_id":recipient.id, "role":"curators"}))
        .await;

    app.assert_database_has("user_roles", json!({"user_id":actor.id, "role":"curators"}))
        .await;

    app.assert_database_has("user_roles", json!({"user_id":recipient.id, "role":"delegates"}))
        .await;

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_exact_json(catalog);

    assert_management_grant_locked().await
}

/// Management authority is checked before either route parameter, even for a direct grantor.
#[laravel::test(app = common::management_app)]
async fn revocation_checks_management_before_the_target(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    let grantor = TestAccount::persist().await?;

    app.post("/api/roles")
        .acting_as(&actor)
        .json(
            json!({"key":"grantors", "name":"Grantors", "permissions":["roles.grant"], "grantable_roles":["curators"]}),
        )
        .await
        .assert_created();

    assign_role(&grantor, "grantors").await?;

    let assignment = format!("/api/users/{}/roles/curators", actor.id);

    app.delete(&assignment).acting_as(&grantor).await.assert_forbidden();

    let missing = TestAccount::new();

    let overflow = format!("8{}", actor.id.to_string().chars().skip(1).collect::<String>());

    for url in [
        "/api/users/malformed/roles/curators".into(),
        format!("/api/users/{overflow}/roles/curators"),
        format!("/api/users/{}/roles/bad!", actor.id),
        format!("/api/users/{}/roles/missing", actor.id),
        format!("/api/users/{}/roles/curators", missing.id),
    ] {
        app.delete(&url).acting_as(&grantor).await.assert_forbidden();
        app.delete(&url).acting_as(&actor).await.assert_not_found();
    }

    app.assert_database_has("user_roles", json!({"user_id":actor.id,"role":"curators"}))
        .await;

    Ok(())
}

/// A database failure after the row is deleted restores the assignment and the actor's access to the role catalog.
#[laravel::test(app = common::management_app)]
async fn failed_self_revocation_rolls_back_the_assignment(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    db::query!(
        "CREATE FUNCTION reject_removal() RETURNS trigger LANGUAGE plpgsql AS $$
                   BEGIN RAISE EXCEPTION 'simulated revocation failure'; END $$;
                CREATE TRIGGER reject_removal AFTER DELETE ON user_roles
                   FOR EACH ROW EXECUTE FUNCTION reject_removal()"
    )
    .unprepared()
    .await?;

    app.delete(format!("/api/users/{}/roles/curators", actor.id))
        .acting_as(&actor)
        .await
        .assert_internal_server_error();

    app.assert_database_has("user_roles", json!({"user_id":actor.id, "role":"curators"}))
        .await;

    app.get("/api/roles").acting_as(&actor).await.assert_ok();

    Ok(())
}
