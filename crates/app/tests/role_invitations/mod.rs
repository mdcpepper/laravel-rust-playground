//! Staged access through the public invitation endpoints.

use laravel::{
    db,
    str::Ulid,
    testing::{TestResponse, prelude::*},
};

use roles::GrantRoles;
use test_accounts::{Account, PASSWORD};

use crate::common;

use super::{
    EMAIL, accept, app_with_committed_invitation, invitation_app, invite_with_roles, wait_for_blocked_sessions,
};

/// Creates a sponsor, signs it in on this host and delivers the requested invitation.
///
/// # Errors
///
/// Returns a fixture, sign-in or delivery error.
///
/// # Panics
///
/// Panics if the session belongs to the wrong account, sign-in or creation fails,
/// or the recipient gets no code.
pub(super) async fn sponsored_invitation(app: &Application, roles: &[&str]) -> laravel::Result<String> {
    let login = sponsor().await?.sign_in(app).await?;

    invite_with_roles(app, &login, roles).await
}

/// Builds a graph with a two-hop grant, a cycle, a self-edge and a disabled outgoing rule.
///
/// # Errors
///
/// Returns an account or storage error if any part of the graph cannot be created.
pub(super) async fn sponsor() -> laravel::Result<Account> {
    let inviter = common::inviter().await?;

    common::assign_role(&inviter, "sponsors", &[GrantRoles::PERMISSION]).await?;

    for key in ["alpha", "beta", "gamma", "extra"] {
        db::table("roles").insert(db::values! {key:key,name:key}).await?;
    }

    for (role, permission) in [
        ("alpha", "roles.grant"),
        ("beta", "roles.grant"),
        ("gamma", "users.list"),
    ] {
        db::table("role_permissions")
            .insert(db::values! {role:role, permission:permission})
            .await?;
    }

    for (source, target) in [
        ("sponsors", "alpha"),
        ("sponsors", "extra"),
        ("alpha", "alpha"),
        ("alpha", "beta"),
        ("beta", "alpha"),
        ("beta", "gamma"),
        ("gamma", "extra"),
    ] {
        db::table("role_grant_rules")
            .insert(db::values! {source:source,target:target})
            .await?;
    }

    Ok(inviter)
}

/// Verifies that neither credentials, verification, nor an earlier assignment escaped rollback.
async fn assert_pending(app: &Application) -> laravel::Result<()> {
    let user = Account::by_email(EMAIL).await?;

    assert!(user.email_verified_at.is_none());
    assert!(user.invitation_accepted_at.is_none());

    app.assert_database_has("users", json!({"id":user.id,"password":"!"}))
        .await;

    app.assert_database_missing("user_roles", json!({"user_id":user.id}))
        .await;

    app.assert_database_has("invitations", json!({"user_id":user.id})).await;

    Ok(())
}

/// Applies one policy edit, compares the denial with an unknown code and checks the reservation.
async fn assert_expansion_blocked(app: &Application, edit: &'static str) -> laravel::Result<()> {
    let code = sponsored_invitation(app, &["alpha"]).await?;

    db::default_connection()?.query(edit).unprepared().await?;

    assert_unusable_code(app, &code).await
}

/// A denial must look like an unknown code and leave the reservation untouched.
async fn assert_unusable_code(app: &Application, code: &str) -> laravel::Result<()> {
    let unknown = accept(app, "unknown", PASSWORD).await;
    unknown.assert_unprocessable().assert_invalid(&["token"]);

    accept(app, code, PASSWORD)
        .await
        .assert_exact_json(unknown.json())
        .assert_unprocessable();

    assert_pending(app).await
}

/// Reads every live assignment for the recipient in stable key order.
async fn assigned_roles(recipient: Ulid) -> laravel::Result<Vec<String>> {
    db::table("user_roles")
        .filter(db::col("user_id").eq(recipient))
        .order_by("role")
        .pluck::<String>("role")
        .await
}

/// The two roots share gamma. Alpha and beta cycle, alpha grants itself,
/// and the disconnected island must stay out of both offers.
#[laravel::test(app = invitation_app)]
async fn invitations_store_exactly_the_reachable_role_powers(app: Application) -> laravel::Result<()> {
    let login = sponsor().await?.sign_in(&app).await?;

    db::query!(
        "INSERT INTO roles VALUES ('delta','Delta'), ('island','Island');
         INSERT INTO role_permissions VALUES ('delta','roles.grant'), ('island','roles.grant'), ('extra','roles.manage');
         INSERT INTO role_grant_rules VALUES ('sponsors','delta'), ('delta','gamma'), ('island','island')"
    )
    .unprepared()
    .await?;

    let issue = async |email: &'static str| {
        app.post("/api/invitations")
            .with_cookies_from(&login)
            .json(json!({"name":"Reader", "email":email, "roles":["delta","alpha","alpha"]}))
            .await
            .assert_status(201)
            .assert_json_path("requested_roles", json!(["alpha", "delta"]));

        db::table("invitations")
            .filter(db::col("email").eq(email))
            .value::<serde_json::Value>("role_policy")
            .await
    };

    let mut expected = json!({
        "requested": ["alpha", "delta"],
        "powers": {
            "alpha": {"permissions": ["roles.grant"], "targets": ["alpha", "beta"]},
            "beta": {"permissions": ["roles.grant"], "targets": ["alpha", "gamma"]},
            "delta": {"permissions": ["roles.grant"], "targets": ["gamma"]},
            "gamma": {"permissions": ["users.list"], "targets": []}
        }
    });

    assert_eq!(issue("before@example.test").await?.as_ref(), Some(&expected));

    db::table("role_permissions")
        .insert(db::values! {role:"gamma", permission:"roles.grant"})
        .await?;

    expected["powers"]["gamma"] = json!({"permissions": ["roles.grant", "users.list"], "targets": ["extra"]});
    expected["powers"]["extra"] = json!({"permissions": ["roles.manage"], "targets": []});

    assert_eq!(issue("after@example.test").await?, Some(expected));

    Ok(())
}

/// A missing descendant in the stored offer cannot authorize its current powers.
#[laravel::test(app = invitation_app)]
async fn an_incomplete_offer_blocks_resend_and_activation(app: Application) -> laravel::Result<()> {
    let owner = sponsor().await?;
    let login = owner.sign_in(&app).await?;
    let code = invite_with_roles(&app, &login, &["alpha"]).await?;
    let id = Account::by_email(EMAIL).await?.id;

    db::query!("UPDATE invitations SET role_policy = role_policy #- ARRAY['powers', 'gamma']")
        .statement()
        .await?;

    app.post(format!("/api/invitations/{id}/resend"))
        .with_cookies_from(&login)
        .await
        .assert_status(409);

    app.assert_database_empty("invitation_resend_limits").await;
    assert_unusable_code(&app, &code).await
}

/// Restore one fact at a time. The guest must see the same rejection even
/// when the inviter can distinguish a missing role, a lost path and expansion.
#[laravel::test(app = invitation_app)]
async fn overlapping_failures_preserve_the_pending_invitation(app: Application) -> laravel::Result<()> {
    let login = sponsor().await?.sign_in(&app).await?;

    app.post("/api/invitations")
        .with_cookies_from(&login)
        .json(json!({"name":"Recipient", "email":EMAIL, "roles":["alpha","extra"]}))
        .await
        .assert_created();

    let id = Account::by_email(EMAIL).await?.id;
    let path = format!("/api/invitations/{id}/resend");

    let reservation = async || {
        db::query!("SELECT to_jsonb(i) FROM invitations i")
            .scalar::<serde_json::Value>()
            .await
    };

    let original = reservation().await?.unwrap();

    let code = laravel::crypt::decrypt_string(original["encrypted_code"].as_str().unwrap())?;

    for (edit, status) in [
        (
            "DELETE FROM roles WHERE key='extra'; INSERT INTO role_permissions VALUES ('gamma','roles.manage')",
            409,
        ),
        ("INSERT INTO roles VALUES ('extra','Extra')", 403),
        ("INSERT INTO role_grant_rules VALUES ('sponsors','extra')", 409),
    ] {
        db::default_connection()?.query(edit).unprepared().await?;

        app.post(&path).with_cookies_from(&login).await.assert_status(status);

        app.assert_database_empty("invitation_resend_limits").await;
        assert_eq!(reservation().await?.as_ref(), Some(&original));

        assert_unusable_code(&app, &code).await?;
        assert_eq!(reservation().await?.as_ref(), Some(&original));
    }

    Ok(())
}

/// A new sensitive permission two edges away expands the approved role.
#[laravel::test(app = invitation_app)]
async fn two_hop_expansion_blocks_activation(app: Application) -> laravel::Result<()> {
    assert_expansion_blocked(&app, "INSERT INTO role_permissions VALUES ('gamma','roles.manage')").await
}

/// The union of reachable roles stays the same when a second source can grant gamma.
#[laravel::test(app = invitation_app)]
async fn a_new_edge_between_reachable_roles_blocks_activation(app: Application) -> laravel::Result<()> {
    assert_expansion_blocked(&app, "INSERT INTO role_grant_rules VALUES ('alpha','gamma')").await
}

/// Moving an existing permission can expand a role even when the permission union stays the same.
#[laravel::test(app = invitation_app)]
async fn moving_a_permission_between_reachable_roles_blocks_activation(app: Application) -> laravel::Result<()> {
    assert_expansion_blocked(
        &app,
        "UPDATE role_permissions SET role='beta' WHERE role='gamma' AND permission='users.list'",
    )
    .await
}

/// Grant permission enables the existing, previously ineffective gamma-to-extra rule.
#[laravel::test(app = invitation_app)]
async fn enabling_a_dormant_rule_blocks_activation(app: Application) -> laravel::Result<()> {
    assert_expansion_blocked(&app, "INSERT INTO role_permissions VALUES ('gamma','roles.grant')").await
}

/// A missing requested role is never silently omitted.
#[laravel::test(app = invitation_app)]
async fn a_missing_requested_role_blocks_activation(app: Application) -> laravel::Result<()> {
    assert_expansion_blocked(&app, "DELETE FROM roles WHERE key='alpha'").await
}

/// Both grant paths remain intact when the inviter loses only `users.invite`.
#[laravel::test(app = invitation_app)]
async fn grant_paths_alone_cannot_authorize_acceptance(app: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&app, &["alpha", "extra"]).await?;
    let recipient = Account::by_email(EMAIL).await?;

    db::table("role_permissions")
        .filter(db::col("role").eq("recruiters"))
        .filter(db::col("permission").eq("users.invite"))
        .delete()
        .await?;

    assert_unusable_code(&app, &code).await?;

    db::table("role_permissions")
        .insert(db::values! { role: "recruiters", permission: "users.invite" })
        .await?;

    accept(&app, &code, PASSWORD).await.assert_no_content().assert_guest();

    let activated = Account::by_id(recipient.id).await?;

    assert_eq!(activated.email, recipient.email);
    assert!(activated.email_verified_at.is_some());

    app.assert_database_empty("invitations").await;

    assert_eq!(assigned_roles(recipient.id).await?, ["alpha", "extra"]);

    Ok(())
}

/// Current authority may come from a different source. Reductions and display names are safe.
#[laravel::test(app = invitation_app)]
async fn an_alternate_grant_path_allows_reduced_powers(app: Application) -> laravel::Result<()> {
    let inviter = sponsor().await?;
    let login = inviter.sign_in(&app).await?;

    invite_with_roles(&app, &login, &["alpha", "extra"]).await?;

    let user = Account::by_email(EMAIL).await?;
    let offer = async || db::table("invitations").value::<serde_json::Value>("role_policy").await;
    let original = offer().await?.unwrap();

    common::assign_role(&inviter, "alternate", &[GrantRoles::PERMISSION]).await?;

    db::query!(
        "INSERT INTO role_grant_rules VALUES ('alternate','alpha');
               DELETE FROM role_grant_rules WHERE source='sponsors' AND target='alpha';
               UPDATE roles SET name='New name' WHERE key='alpha';
               DELETE FROM role_grant_rules WHERE source='beta' AND target='gamma';
               INSERT INTO role_permissions VALUES ('gamma','roles.manage')"
    )
    .unprepared()
    .await?;

    app.post(format!("/api/invitations/{}/resend", user.id))
        .with_cookies_from(&login)
        .await
        .assert_status(202);

    assert_eq!(offer().await?, Some(original));
    assert_pending(&app).await?;

    let mailbox = laravel::mail::fake();

    users::invitations::deliver_pending().await?;

    let messages = mailbox.sent::<laravel::mail::Message>();
    let code = messages.first().unwrap().text().unwrap().lines().last().unwrap();

    accept(&app, code, PASSWORD).await.assert_no_content().assert_guest();
    assert_eq!(assigned_roles(user.id).await?, ["alpha", "extra"]);

    Ok(())
}

/// PostgreSQL receives both requested assignments in a single insert at acceptance.
#[laravel::test(app = invitation_app)]
async fn acceptance_inserts_all_requested_roles_in_one_statement(app: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&app, &["alpha", "extra"]).await?;

    db::query!(
        "CREATE TEMP TABLE assignment_inserts (row_count bigint);
         CREATE FUNCTION record_assignment_insert() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             INSERT INTO assignment_inserts SELECT count(*) FROM assigned;
             RETURN NULL;
         END $$;
         CREATE TRIGGER record_assignment_insert AFTER INSERT ON user_roles
             REFERENCING NEW TABLE AS assigned FOR EACH STATEMENT EXECUTE FUNCTION record_assignment_insert()"
    )
    .unprepared()
    .await?;

    accept(&app, &code, PASSWORD).await.assert_no_content();

    assert_eq!(db::table("assignment_inserts").pluck::<i64>("row_count").await?, [2]);

    Ok(())
}

/// A database error on the second assignment undoes activation and the first assignment.
#[laravel::test(app = invitation_app)]
async fn failure_on_later_assignment_leaves_the_code_retryable(app: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&app, &["alpha", "extra"]).await?;

    db::query!(
        "CREATE FUNCTION reject_extra() RETURNS trigger LANGUAGE plpgsql AS $$
                  BEGIN RAISE EXCEPTION 'simulated assignment failure'; END $$;
                CREATE TRIGGER reject_extra BEFORE INSERT ON user_roles FOR EACH ROW
                  WHEN (NEW.role='extra') EXECUTE FUNCTION reject_extra()"
    )
    .unprepared()
    .await?;

    accept(&app, &code, PASSWORD).await.assert_internal_server_error();

    assert_pending(&app).await?;

    db::query!("DROP TRIGGER reject_extra ON user_roles")
        .unprepared()
        .await?;

    accept(&app, &code, PASSWORD).await.assert_no_content();

    Ok(())
}

/// Commits a policy or assignment edit once acceptance is waiting for its lock.
async fn accept_during_edit(app: &Application, code: &str, edit: &'static str) -> laravel::Result<TestResponse> {
    let pool = sqlx::PgPool::connect(&test_postgres::database_url().await?).await?;
    let mut tx = pool.begin().await?;

    sqlx::query(edit).execute(&mut *tx).await?;

    let (accepted, edited) = tokio::join!(accept(app, code, PASSWORD), async {
        wait_for_blocked_sessions(&pool, 1).await?;

        Ok::<_, laravel::Error>(tx.commit().await?)
    });

    edited?;

    Ok(accepted)
}

/// A concurrent edit that invalidates the invitation leaves the account pending.
async fn assert_edit_blocks_acceptance(code: &str, edit: &'static str) -> laravel::Result<()> {
    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        accept_during_edit(&app, code, edit)
            .await?
            .assert_unprocessable()
            .assert_invalid(&["token"]);

        assert_pending(&app).await
    })
    .await
}

/// An uncommitted new edge must be included if its writer wins the policy lock.
#[laravel::test(app = invitation_app)]
async fn a_concurrent_edge_insertion_blocks_activation(fixture: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&fixture, &["alpha"]).await?;

    assert_edit_blocks_acceptance(&code, "INSERT INTO role_grant_rules VALUES ('alpha','gamma')").await
}

/// Removing the inviter’s only complete path while acceptance waits denies the entire operation.
#[laravel::test(app = invitation_app)]
async fn a_concurrent_grant_revocation_blocks_activation(fixture: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&fixture, &["alpha"]).await?;

    assert_edit_blocks_acceptance(&code, "DELETE FROM user_roles WHERE role='sponsors'").await
}

/// Two sources cover alpha, but only sponsors can grant extra. Losing that
/// assignment while locking the second target must leave both roles pending.
#[laravel::test(app = invitation_app)]
async fn multiple_grant_paths_for_one_role_cannot_cover_a_lost_path_for_another(
    fixture: Application,
) -> laravel::Result<()> {
    let inviter = sponsor().await?;

    common::assign_role(&inviter, "delegates", &[GrantRoles::PERMISSION]).await?;

    db::table("role_grant_rules")
        .insert(db::values! {source: "delegates", target: "alpha"})
        .await?;

    let login = inviter.sign_in(&fixture).await?;
    let code = invite_with_roles(&fixture, &login, &["alpha", "extra"]).await?;

    assert_edit_blocks_acceptance(&code, "DELETE FROM user_roles WHERE role='sponsors'").await
}

/// A two-role invitation can still be accepted when the second target's grant path moves during locking.
#[laravel::test(app = invitation_app)]
async fn acceptance_retries_a_replaced_path_for_one_of_two_roles(fixture: Application) -> laravel::Result<()> {
    let inviter = sponsor().await?;

    common::assign_role(&inviter, "delegates", &[GrantRoles::PERMISSION]).await?;

    db::query!(
        "UPDATE role_grant_rules SET source='delegates' WHERE source='sponsors' AND target='extra';
         INSERT INTO role_grant_rules VALUES ('beta', 'extra')"
    )
    .unprepared()
    .await?;

    let login = inviter.sign_in(&fixture).await?;
    let code = invite_with_roles(&fixture, &login, &["alpha", "extra"]).await?;

    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        accept_during_edit(&app, &code, "UPDATE user_roles SET role='beta' WHERE role='delegates'")
            .await?
            .assert_no_content();

        let recipient = Account::by_email(EMAIL).await?;

        assert_eq!(assigned_roles(recipient.id).await?, ["alpha", "extra"]);

        Ok(())
    })
    .await
}

/// Canceling only needs invitation authority. A fresh reservation starts with its own selected roles.
#[laravel::test(app = invitation_app)]
async fn a_cancelled_code_cannot_apply_staged_roles_to_the_replacement(app: Application) -> laravel::Result<()> {
    let inviter = sponsor().await?;

    let login = inviter.sign_in(&app).await?;
    let old = invite_with_roles(&app, &login, &["alpha"]).await?;

    let original = Account::by_email(EMAIL).await?;

    db::table("user_roles")
        .filter(db::col("role").eq("sponsors"))
        .delete()
        .await?;

    app.delete(format!("/api/invitations/{}", original.id))
        .with_cookies_from(&login)
        .await
        .assert_no_content();

    let fresh = super::invite_as(&app, &login).await?;

    accept(&app, &old, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    assert_pending(&app).await?;

    accept(&app, &fresh, PASSWORD).await.assert_no_content();

    let replacement = Account::by_email(EMAIL).await?;

    assert_ne!(original.id, replacement.id);

    app.assert_database_missing("user_roles", json!({"user_id":replacement.id}))
        .await;

    Ok(())
}

/// Registration after expiry releases the staged access with the retired account.
#[laravel::test(app = invitation_app)]
async fn expired_roles_cannot_be_claimed_by_a_new_registrant(app: Application) -> laravel::Result<()> {
    app.freeze_second();

    let code = sponsored_invitation(&app, &["alpha"]).await?;

    app.travel(48.hours());

    app.post("/api/register")
        .json(json!({"name":"Registrant","email":EMAIL,"password":PASSWORD}))
        .await
        .assert_status(201)
        .assert_json_path("roles", json!([]));

    accept(&app, &code, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    let replacement = Account::by_email(EMAIL).await?;

    app.assert_database_missing("user_roles", json!({"user_id":replacement.id}))
        .await;

    Ok(())
}

/// The recipient cannot supply any of the facts used in the policy recheck.
#[laravel::test(app = invitation_app)]
async fn acceptance_only_uses_stored_authority(app: Application) -> laravel::Result<()> {
    let inviter = sponsor().await?;

    let login = inviter.sign_in(&app).await?;
    let code = invite_with_roles(&app, &login, &["alpha"]).await?;

    for (field, value) in [
        ("inviter_id", json!(inviter.id)),
        ("roles", json!(["extra"])),
        ("role_policy", json!({})),
    ] {
        let mut body = json!({"token":code,"password":PASSWORD});

        body[field] = value;

        app.post(super::ACCEPT)
            .json(body)
            .await
            .assert_unprocessable()
            .assert_invalid(&[field]);
    }

    assert_pending(&app).await
}

/// Issuance rechecks both grants when the inviting assignment moves during the batch lock.
#[laravel::test(app = invitation_app)]
async fn issuing_with_roles_rechecks_a_concurrent_assignment_change(_fixture: Application) -> laravel::Result<()> {
    let inviter = sponsor().await?;

    db::table("role_permissions")
        .insert(db::values! { role: "extra", permission: "users.invite" })
        .await?;

    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        let pool = sqlx::PgPool::connect(&test_postgres::database_url().await?).await?;

        let login = inviter.sign_in(&app).await?;

        for (from, to, email, status) in [
            ("recruiters", "extra", "allowed@example.test", 201),
            ("extra", "beta", "denied@example.test", 403),
        ] {
            let mut edit = pool.begin().await?;

            sqlx::query("UPDATE user_roles SET role=$1 WHERE user_id=$2 AND role=$3")
                .bind(to)
                .bind(inviter.id.to_string())
                .bind(from)
                .execute(&mut *edit)
                .await?;

            let issue = app
                .post("/api/invitations")
                .with_cookies_from(&login)
                .json(json!({ "name": "Invitee", "email": email, "roles": ["alpha"] }));

            let (response, committed) = tokio::join!(async { issue.await }, async {
                wait_for_blocked_sessions(&pool, 1).await?;

                Ok::<_, laravel::Error>(edit.commit().await?)
            });

            committed?;

            response.assert_status(status);
        }

        app.assert_database_has("invitations", json!({ "email": "allowed@example.test" }))
            .await;

        app.assert_database_missing("users", json!({ "email": "denied@example.test" }))
            .await;

        Ok(())
    })
    .await
}

/// When an invite permission moves atomically, the waiting acceptance can lock its new source.
#[laravel::test(app = invitation_app)]
async fn acceptance_finds_an_invite_grant_replaced_during_its_lock_wait(fixture: Application) -> laravel::Result<()> {
    let inviter = sponsor().await?;

    let login = inviter.sign_in(&fixture).await?;
    let code = invite_with_roles(&fixture, &login, &["alpha"]).await?;

    db::table("roles")
        .insert(db::values! {key:"new-inviters",name:"New inviters"})
        .await?;

    db::table("role_permissions")
        .insert(db::values! {role:"new-inviters",permission:"users.invite"})
        .await?;

    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        accept_during_edit(
            &app,
            &code,
            "UPDATE user_roles SET role='new-inviters' WHERE role='recruiters'",
        )
        .await?
        .assert_no_content();

        let user = Account::by_email(EMAIL).await?;

        app.assert_database_has("user_roles", json!({"user_id":user.id,"role":"alpha"}))
            .await;

        Ok(())
    })
    .await
}

/// A dormant outgoing rule does not bring its target's permissions into an invitation.
#[laravel::test(app = invitation_app)]
async fn expansion_beyond_a_disabled_rule_is_safe(app: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&app, &["alpha"]).await?;

    db::table("role_permissions")
        .insert(db::values! {role: "extra", permission: "roles.manage"})
        .await?;

    accept(&app, &code, PASSWORD).await.assert_no_content();

    let recipient = Account::by_email(EMAIL).await?;

    assert_eq!(
        db::table("user_roles")
            .filter(db::col("user_id").eq(recipient.id))
            .pluck::<String>("role")
            .await?,
        ["alpha"]
    );

    Ok(())
}

/// Losing a rule for one of two requested roles leaves even the still-authorized role unassigned.
#[laravel::test(app = invitation_app)]
async fn revoking_one_target_blocks_the_entire_invitation(app: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&app, &["alpha", "extra"]).await?;

    db::table("role_grant_rules")
        .filter(db::col("source").eq("sponsors"))
        .filter(db::col("target").eq("extra"))
        .delete()
        .await?;

    accept(&app, &code, PASSWORD)
        .await
        .assert_unprocessable()
        .assert_invalid(&["token"]);

    assert_pending(&app).await
}

/// A new permission cannot commit between the snapshot comparison and the assignment.
#[laravel::test(app = invitation_app)]
async fn expansion_waits_for_an_authorized_acceptance_to_commit(fixture: Application) -> laravel::Result<()> {
    let code = sponsored_invitation(&fixture, &["alpha"]).await?;
    let app = app_with_committed_invitation().await?;

    app.scope(async || {
        let pool = sqlx::PgPool::connect(&test_postgres::database_url().await?).await?;

        let mut barrier = pool.begin().await?;

        sqlx::query("LOCK TABLE user_roles IN SHARE MODE")
            .execute(&mut *barrier)
            .await?;

        let (accepted, expanded) = tokio::join!(accept(&app, &code, PASSWORD), async {
            wait_for_blocked_sessions(&pool, 1).await?;

            let (inserted, released) = tokio::join!(
                sqlx::query("INSERT INTO role_permissions VALUES ('gamma','roles.manage')").execute(&pool),
                async {
                    wait_for_blocked_sessions(&pool, 2).await?;

                    Ok::<_, laravel::Error>(barrier.commit().await?)
                }
            );

            released?;

            Ok::<_, laravel::Error>(inserted?.rows_affected())
        });

        assert_eq!(expanded?, 1);

        accepted.assert_no_content();

        let user = Account::by_email(EMAIL).await?;

        app.assert_database_has("user_roles", json!({"user_id":user.id,"role":"alpha"}))
            .await;

        Ok(())
    })
    .await
}
