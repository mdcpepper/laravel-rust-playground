//! Feature coverage for role management and assignments.

mod common;
mod revocation;

use laravel::{config::Config, db, testing::prelude::*};

use roles::{GrantRoles, Permission, PermissionCatalog};

use common::{
    TestAccount, account_with_role_management, allow_role_grants, assert_management_grant_locked, assign_role,
    seeded_account,
};

/// Providers can register prefixes and Unicode keys in any order.
#[test]
fn registration_keeps_declarations_in_lexical_order() {
    let mut config = Config::default();

    let mut keys = [
        "reports.view",
        "équipe",
        "reports",
        "reports.edit",
        "accounts",
        "équipe.list",
    ];

    for key in keys {
        Permission::new(key).register(&mut config);
    }

    keys.sort_unstable();

    assert_eq!(config.section::<PermissionCatalog>().keys().collect::<Vec<_>>(), keys);
}

/// Later provider registrations cannot expand a previously captured catalog.
#[test]
fn cloned_catalog_keeps_its_original_declarations() -> laravel::Result<()> {
    let mut config = Config::default();

    GrantRoles::PERMISSION.register(&mut config);

    let snapshot = config.section::<PermissionCatalog>().clone();

    let new = Permission::new("reports.view");
    new.register(&mut config);

    assert_eq!(snapshot.decode("roles.grant")?, GrantRoles::PERMISSION);
    assert!(snapshot.decode(new.key()).is_err());
    assert_eq!(config.section::<PermissionCatalog>().decode(new.key())?, new);

    Ok(())
}

/// A second provider cannot silently redeclare an existing key.
#[test]
#[should_panic(expected = "Duplicate permission key: reports")]
fn registration_rejects_a_duplicate_between_other_keys() {
    let mut config = Config::default();

    for key in ["reports.view", "reports", "accounts", "reports"] {
        Permission::new(key).register(&mut config);
    }
}

/// Installing the package registers its permissions and leaves the choice of roles to the host.
#[laravel::test(app = common::unseeded_app)]
async fn package_installs_its_permissions_with_an_empty_role_catalog(app: Application) -> laravel::Result<()> {
    app.assert_database_empty("roles").await;

    let keys = db::table("permissions").order_by("key").pluck::<String>("key").await?;

    assert_eq!(keys, [GrantRoles::PERMISSION.key(), "roles.manage"]);

    assert_eq!(
        keys,
        app.config().section::<PermissionCatalog>().keys().collect::<Vec<_>>()
    );

    Ok(())
}

/// A rename locks both grants even though neither grant is being modified.
#[laravel::test(app = common::locking_app)]
async fn policy_edits_hold_the_supporting_assignment_and_permission(app: Application) -> laravel::Result<()> {
    let actor = seeded_account().await?;

    app.patch("/api/roles/curators")
        .acting_as(&actor)
        .json(json!({ "name": "Editors" }))
        .await
        .assert_ok();

    assert_management_grant_locked().await
}

/// Discovery reflects provider declarations even if there are unrelated keys in storage.
#[laravel::test(app = common::management_app)]
async fn role_management_exposes_the_hosts_declared_permissions(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    db::table("permissions")
        .insert(db::values! { key: "unregistered" })
        .await?;

    app.get("/api/permissions")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("total", 3)
        .assert_json_path("data", json!(["reports.view", "roles.grant", "roles.manage"]));

    Ok(())
}

/// Only declarations from the host contribute to page boundaries and totals.
#[laravel::test(app = common::paginated_permissions_app)]
async fn permission_catalog_pages_the_declared_keys_in_order(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    app.get("/api/permissions?page=0")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("current_page", 1)
        .assert_json_path("total", 16)
        .assert_json_path("per_page", 15)
        .assert_json_path_where("next_page_url", |url: String| url.ends_with("/api/permissions?page=2"))
        .assert_json_count_at("data", 15)
        .assert_json_path("data.0", "audit.read")
        .assert_json_path("data.14", "roles.grant");

    app.get("/api/permissions?page=2")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("data", json!(["roles.manage"]))
        .assert_json_path("total", 16)
        .assert_json_path("next_page_url", json!(null));

    app.get("/api/permissions?page=3")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("data", json!([]))
        .assert_json_path("total", 16);

    Ok(())
}

/// The catalog pages whole definitions in stable key order, including unassigned roles.
#[laravel::test(app = common::management_app)]
async fn role_catalog_paginates_by_key(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    for number in (1..=15).rev() {
        let key = format!("role-{number:02}");
        db::table("roles")
            .insert(db::values! { key: key, name: "Role" })
            .await?;
    }

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("current_page", 1)
        .assert_json_path("per_page", 15)
        .assert_json_path("total", 16)
        .assert_json_path("last_page", 2)
        .assert_json_path_where("next_page_url", |url: String| url.ends_with("/api/roles?page=2"))
        .assert_json_count_at("data", 15)
        .assert_json_path("data.0.key", "curators")
        .assert_json_path("data.14.key", "role-14");

    app.get("/api/roles?page=2")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path("total", 16)
        .assert_json_path("from", 16)
        .assert_json_path("to", 16)
        .assert_json_path("next_page_url", json!(null))
        .assert_json_path(
            "data",
            json!([
                {"key":"role-15", "name":"Role", "permissions":[], "grantable_roles":[]}
            ]),
        );

    app.get("/api/roles?page=3")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("current_page", 3)
        .assert_json_path("total", 16)
        .assert_json_path("data", json!([]));

    Ok(())
}

/// The catalog accepts the same page numbers as the user directory.
#[laravel::test(app = common::management_app)]
async fn role_catalog_normalizes_requested_pages(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    for (requested, current) in [("invalid", 1), ("0", 1), ("4294967296", u32::MAX)] {
        app.get(format!("/api/roles?page={requested}"))
            .acting_as(&actor)
            .await
            .assert_ok()
            .assert_json_path("current_page", current)
            .assert_json_path("total", 1);
    }

    Ok(())
}

/// Listing grantable roles requires `roles.grant` even when the account has `roles.manage`.
#[laravel::test(app = common::management_app)]
async fn grantable_roles_require_grant_permission_even_with_role_management(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;
    let choices = "/api/roles/grantable";

    app.get(choices)
        .acting_as(&actor)
        .await
        .assert_forbidden()
        .assert_json_missing_path("total")
        .assert_json_missing_path("data");

    allow_role_grants("curators").await?;

    app.get(choices)
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("total", 0)
        .assert_json_path("data", json!([]));

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_count_at("data", 1);

    app.get("/api/permissions").acting_as(&actor).await.assert_ok();

    Ok(())
}

/// Pagination counts distinct direct choices before applying the limit and offset.
#[laravel::test(app = common::create)]
async fn grantable_roles_page_only_the_actors_distinct_targets(app: Application) -> laravel::Result<()> {
    let actor = TestAccount::persist().await?;
    for source in ["coordinators", "reviewers"] {
        assign_role(&actor, source).await?;
        allow_role_grants(source).await?;
    }

    for number in (1..=16).rev() {
        let key = format!("choice-{number:02}");
        db::table("roles")
            .insert(db::values! { key: &key, name: "Choice" })
            .await?;
        db::table("role_grant_rules")
            .insert(db::values! { source: "reviewers", target: key })
            .await?;
    }

    db::table("role_grant_rules")
        .insert(db::values! { source: "coordinators", target: "choice-01" })
        .await?;

    app.get("/api/roles/grantable")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("total", 16)
        .assert_json_path("per_page", 15)
        .assert_json_path("last_page", 2)
        .assert_json_path_where("next_page_url", |url: String| {
            url.ends_with("/api/roles/grantable?page=2")
        })
        .assert_json_count_at("data", 15)
        .assert_json_path("data.0.key", "choice-01")
        .assert_json_path("data.14.key", "choice-15");

    app.get("/api/roles/grantable?page=2")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path("total", 16)
        .assert_json_count_at("data", 1)
        .assert_json_path("data.0.key", "choice-16");

    app.get("/api/roles/grantable?page=3")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("total", 16)
        .assert_json_path("data", json!([]));

    Ok(())
}

/// Overlapping assignments expose each direct choice once and only its effective onward grants.
#[laravel::test(app = common::management_app)]
async fn grantable_roles_show_direct_choices_and_their_current_powers(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    let grantor = TestAccount::persist().await?;

    let choices = "/api/roles/grantable";

    for (key, permissions, targets) in [
        ("readers", vec!["reports.view"], vec![]),
        ("observers", vec![], vec!["readers"]),
        ("leads", vec!["roles.grant"], vec!["readers"]),
        ("agents", vec!["roles.grant"], vec!["observers", "agents", "leads"]),
        ("deputies", vec!["roles.grant"], vec!["leads"]),
        ("trainees", vec![], vec!["readers"]),
    ] {
        app.post("/api/roles")
            .acting_as(&actor)
            .json(json!({"key": key, "name": key, "permissions": permissions, "grantable_roles": targets}))
            .await
            .assert_status(201);
    }

    for source in ["deputies", "trainees"] {
        assign_role(&grantor, source).await?;
    }

    app.get(choices).acting_as(&grantor).await.assert_ok().assert_json_path(
        "data",
        json!([
            {"key":"leads", "name":"leads", "permissions":["roles.grant"], "grantable_roles":["readers"]}
        ]),
    );

    assign_role(&grantor, "agents").await?;

    app.patch("/api/roles/leads")
        .acting_as(&actor)
        .json(json!({"name":"Team leads", "permissions":["roles.grant","reports.view"], "grantable_roles":["readers","agents"]}))
        .await
        .assert_ok();

    app.get(choices).acting_as(&grantor).await.assert_ok().assert_json_path("data", json!([
        {"key":"agents", "name":"agents", "permissions":["roles.grant"], "grantable_roles":["agents","leads","observers"]},
        {"key":"leads", "name":"Team leads", "permissions":["reports.view","roles.grant"], "grantable_roles":["agents","readers"]},
        {"key":"observers", "name":"observers", "permissions":[], "grantable_roles":[]}
    ]));

    app.patch("/api/roles/agents")
        .acting_as(&actor)
        .json(json!({"grantable_roles":[]}))
        .await
        .assert_ok();

    let recipient = TestAccount::persist().await?;

    app.post(format!("/api/users/{}/roles", recipient.id))
        .acting_as(&grantor)
        .json(json!({"role":"observers"}))
        .await
        .assert_forbidden();

    app.assert_database_missing("user_roles", json!({"user_id": recipient.id}))
        .await;

    app.get(choices).acting_as(&grantor).await.assert_ok().assert_json_path("data", json!([
        {"key":"leads", "name":"Team leads", "permissions":["reports.view","roles.grant"], "grantable_roles":["agents","readers"]}
    ]));

    Ok(())
}

/// The discovery URL is also a valid role's management URL for PATCH.
#[laravel::test(app = common::management_app)]
async fn a_role_keyed_grantable_can_be_edited(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    app.post("/api/roles")
        .acting_as(&actor)
        .json(json!({"key":"grantable", "name":"Original", "permissions":[]}))
        .await
        .assert_status(201);

    app.patch("/api/roles/grantable")
        .acting_as(&actor)
        .json(json!({"name":"Renamed"}))
        .await
        .assert_ok()
        .assert_json_path("name", "Renamed");

    Ok(())
}

/// A new role can include `roles.manage` even if its creator lacks `roles.grant`.
#[laravel::test(app = common::management_app)]
async fn role_management_allows_creating_and_listing_runtime_roles(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    let definition = json!({
        "key": "Audit.team_7-west", "name": "Équipe d’audit",
        "permissions": ["reports.view", "roles.manage"],
        "grantable_roles": ["Audit.team_7-west", "curators"]
    });

    app.post("/api/roles")
        .acting_as(&actor)
        .json(json!({
            "key": "Audit.team_7-west", "name": "Équipe d’audit",
            "permissions": ["roles.manage", "reports.view", "roles.manage"],
            "grantable_roles": ["curators", "Audit.team_7-west", "curators"]
        }))
        .await
        .assert_status(201)
        .assert_exact_json(&definition);

    let empty = json!({ "key": "visitors", "name": "Visitors", "permissions": [] });

    app.post("/api/roles")
        .acting_as(&actor)
        .json(&empty)
        .await
        .assert_status(201);

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path(
            "data",
            json!([
                definition,
                { "key": "curators", "name": "Curators", "permissions": ["roles.manage"], "grantable_roles": [] },
                {"key":"visitors","name":"Visitors","permissions":[],"grantable_roles":[]}
            ]),
        );

    let target = TestAccount::persist().await?;

    app.post(format!("/api/users/{}/roles", target.id))
        .acting_as(&actor)
        .json(json!({ "role": "Audit.team_7-west" }))
        .await
        .assert_forbidden();

    app.assert_database_count("user_roles", 1).await;

    Ok(())
}

/// Partial edits preserve omitted fields and can remove even the actor's own authority.
#[laravel::test(app = common::management_app)]
async fn editing_an_assigned_role_preserves_its_key(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    let url = "/api/roles/curators";

    for (patch, expected) in [
        (json!({"name": "Editors"}), json!(["roles.manage"])),
        (
            json!({"permissions": ["roles.manage", "reports.view", "reports.view"]}),
            json!(["reports.view", "roles.manage"]),
        ),
        (json!({}), json!(["reports.view", "roles.manage"])),
        (json!({"permissions": []}), json!([])),
    ] {
        app.patch(url)
            .acting_as(&actor)
            .json(patch)
            .await
            .assert_ok()
            .assert_exact_json(
                json!({"key":"curators", "name":"Editors", "permissions":expected,"grantable_roles":[]}),
            );
    }

    app.patch(url)
        .acting_as(&actor)
        .json(json!({"permissions":["roles.manage"]}))
        .await
        .assert_forbidden();

    app.assert_database_empty("role_permissions").await;

    app.assert_database_has("user_roles", json!({"user_id":actor.id, "role":"curators"}))
        .await;

    Ok(())
}

/// Invalid patches leave both the role definition and its assignments intact.
#[laravel::test(app = common::management_app)]
async fn rejected_edits_preserve_the_original_policy(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    app.patch("/api/roles/curators")
        .acting_as(&actor)
        .json(json!({"grantable_roles":["curators"]}))
        .await
        .assert_ok();

    for (field, value) in [
        ("key", json!("other")),
        ("actor_id", json!(actor.id)),
        ("name", json!(null)),
        ("name", json!(7)),
        ("name", json!("  ")),
        ("name", json!("a\0b")),
        ("name", json!("é".repeat(256))),
        ("permissions", json!(null)),
        ("permissions", json!({})),
        ("permissions", json!({"0":"roles.manage"})),
        ("permissions", json!(["roles.manage", "undeclared"])),
        ("grantable_roles", json!(["curators", "missing"])),
        ("grantable_roles", json!(["bad\0key"])),
        ("grantable_roles", json!({"0":"curators"})),
        ("grantable_roles", json!([42])),
        ("grantable_roles", json!(null)),
    ] {
        let mut patch = json!({ "name": "Changed", "permissions": ["reports.view"] });

        patch[field] = value;

        app.patch("/api/roles/curators")
            .acting_as(&actor)
            .json(patch)
            .await
            .assert_unprocessable()
            .assert_invalid(&[field]);
    }

    app.patch("/api/roles/other")
        .acting_as(&actor)
        .json(json!({"name":"Other"}))
        .await
        .assert_not_found();

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path("data", json!([
            { "key": "curators", "name": "Curators", "permissions": ["roles.manage"], "grantable_roles": ["curators"] }
        ]));

    app.assert_database_has("user_roles", json!({"user_id":actor.id, "role":"curators"}))
        .await;

    Ok(())
}

/// Role edits check management authority, then the route key, before validating the patch.
#[laravel::test(app = common::management_app)]
async fn malformed_role_edits_check_permission_before_the_key_and_body(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;
    let member = TestAccount::persist().await?;

    let url = "/api/roles/-invalid";
    let patch = json!({"name": null});

    app.patch(url).acting_as(&member).json(&patch).await.assert_forbidden();
    app.patch(url).acting_as(&actor).json(&patch).await.assert_not_found();

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path(
            "data",
            json!([
                {"key": "curators", "name": "Curators", "permissions": ["roles.manage"], "grantable_roles": []}
            ]),
        );

    Ok(())
}

/// A missing host migration causes a foreign key failure after the role write.
#[laravel::test(app = common::management_app)]
async fn failed_permission_writes_roll_back_the_whole_definition(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    db::table("permissions")
        .filter(db::col("key").eq("reports.view"))
        .delete()
        .await?;

    app.patch("/api/roles/curators")
        .acting_as(&actor)
        .json(json!({ "name": "Changed", "permissions": ["reports.view"] }))
        .await
        .assert_internal_server_error();

    app.post("/api/roles")
        .acting_as(&actor)
        .json(json!({ "key": "other", "name": "Other", "permissions": ["reports.view"] }))
        .await
        .assert_internal_server_error();

    app.get("/api/roles")
        .acting_as(&actor)
        .await
        .assert_ok()
        .assert_json_path(
            "data",
            json!([
                { "key": "curators", "name": "Curators", "permissions": ["roles.manage"], "grantable_roles": [] }
            ]),
        );

    app.assert_database_has("user_roles", json!({"user_id":actor.id, "role":"curators"}))
        .await;

    Ok(())
}

/// Unexpected grant-rule storage failures roll back all parts of a role definition.
#[laravel::test(app = common::management_app)]
async fn grant_rule_storage_errors_roll_back_the_role(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    db::query!("ALTER TABLE role_grant_rules ADD CHECK (target <> 'curators')")
        .unprepared()
        .await?;

    app.post("/api/roles")
        .acting_as(&actor)
        .json(json!({"key":"delegates", "name":"Delegates", "permissions":[], "grantable_roles":["curators"]}))
        .await
        .assert_internal_server_error();

    app.assert_database_missing("roles", json!({"key":"delegates"})).await;

    Ok(())
}

/// All management actions require `roles.manage` before disclosing field or target errors.
#[laravel::test(app = common::create)]
async fn management_requires_its_own_permission(app: Application) -> laravel::Result<()> {
    let actor = TestAccount::persist().await?;

    assign_role(&actor, "coordinators").await?;
    allow_role_grants("coordinators").await?;

    app.get("/api/roles?page=2")
        .acting_as(&actor)
        .await
        .assert_forbidden()
        .assert_json_missing_path("data")
        .assert_json_missing_path("total");

    app.get("/api/permissions").acting_as(&actor).await.assert_forbidden();

    app.post("/api/roles")
        .acting_as(&actor)
        .json(json!({}))
        .await
        .assert_forbidden();

    for url in ["/api/roles/coordinators", "/api/roles/missing", "/api/roles/grantable"] {
        app.patch(url)
            .acting_as(&actor)
            .json(json!({"permissions":["*"]}))
            .await
            .assert_forbidden();
    }

    app.assert_database_count("roles", 2).await;
    app.assert_database_count("role_permissions", 1).await;

    Ok(())
}

/// Invalid definitions cannot reserve a key or introduce a new permission.
#[laravel::test(app = common::management_app)]
async fn invalid_role_definitions_report_field_errors(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    db::table("permissions")
        .insert(db::values! { key: "undeclared" })
        .await?;

    let valid = json!({ "key": "audit", "name": "Audit", "permissions": [] });

    for (field, value) in [
        ("key", json!("curators")),
        ("key", json!(false)),
        ("key", json!("  ")),
        ("key", json!("daily review")),
        ("key", json!("../admin")),
        ("key", json!("..")),
        ("key", json!("audit%2Fadmin")),
        ("key", json!("a".repeat(256))),
        ("name", json!("  ")),
        ("name", json!("a\0b")),
        ("name", json!("a\nb")),
        ("name", json!("é".repeat(256))),
        ("permissions", json!(["*"])),
        ("permissions", json!(["undeclared"])),
        ("permissions", json!({})),
        ("permissions", json!({"0":"reports.view"})),
        ("permissions", json!(null)),
        ("grantable_roles", json!(["audit", "missing"])),
        ("grantable_roles", json!({})),
        ("user_id", json!(actor.id)),
    ] {
        let mut input = valid.clone();

        input[field] = value;

        app.post("/api/roles")
            .acting_as(&actor)
            .json(input)
            .await
            .assert_status(422)
            .assert_invalid(&[field]);
    }

    for field in ["key", "name", "permissions"] {
        let mut input = valid.clone();

        input.as_object_mut().expect("role object").remove(field);

        app.post("/api/roles")
            .acting_as(&actor)
            .json(input)
            .await
            .assert_status(422)
            .assert_invalid(&[field]);
    }

    app.assert_database_count("roles", 1).await;
    app.assert_database_count("role_permissions", 1).await;
    app.assert_database_missing("permissions", json!({ "key": "*" })).await;

    Ok(())
}

/// Signed-in accounts without roles.grant cannot grant roles, even to an existing account.
#[laravel::test(app = common::create)]
async fn granting_roles_requires_the_grant_permission(app: Application) -> laravel::Result<()> {
    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    let body = json!({ "role": "coordinators" });

    let actor = TestAccount::persist().await?;

    app.post(&url)
        .acting_as(&actor)
        .json(json!({ "role": "coordinators", "actor_id": target.id }))
        .await
        .assert_forbidden();

    app.post("/api/users/42/roles")
        .acting_as(&actor)
        .json(&body)
        .await
        .assert_forbidden();

    assign_role(&actor, "reviewers").await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    assign_role(&actor, "coordinators").await?;

    app.post(&url).acting_as(&actor).json(&body).await.assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
        .await;

    Ok(())
}

/// An actor can grant each configured target, including on a retry.
#[laravel::test(app = common::create)]
async fn a_custom_role_with_grant_permission_can_assign_roles(app: Application) -> laravel::Result<()> {
    let actor = TestAccount::persist().await?;

    db::table("roles")
        .insert(db::values! { key: "delegates", name: "delegates" })
        .await?;

    allow_role_grants("delegates").await?;

    db::table("user_roles")
        .insert(db::values! { user_id: actor.id, role: "delegates" })
        .await?;

    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    db::table("roles")
        .insert(db::values! { key: "night-auditor", name: "night-auditor" })
        .await?;

    for role in ["reviewers", "coordinators", "night-auditor"] {
        db::table("role_grant_rules")
            .insert(db::values! {source: "delegates", target: role})
            .await?;

        let body = json!({ "role": role });

        let assignment = json!({ "user_id": target.id, "role": role });

        app.post(&url)
            .acting_as(&actor)
            .json(&body)
            .await
            .assert_status(201)
            .assert_exact_json(&assignment);

        app.post(&url)
            .acting_as(&actor)
            .json(&body)
            .await
            .assert_ok()
            .assert_exact_json(&assignment);

        app.assert_database_has("user_roles", assignment).await;
    }

    app.get("/api/roles/grantable")
        .acting_as(&target)
        .await
        .assert_forbidden();

    app.post(format!("/api/users/{}/roles", actor.id))
        .acting_as(&target)
        .json(json!({ "role": "reviewers" }))
        .await
        .assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": actor.id, "role": "reviewers" }))
        .await;

    app.assert_database_count("user_roles", 4).await;

    Ok(())
}

/// A missing recipient yields 404, while an unrelated write failure yields 500.
#[laravel::test(app = common::create)]
async fn grant_insert_errors_distinguish_missing_recipients(app: Application) -> laravel::Result<()> {
    let actor = TestAccount::persist().await?;
    let target = TestAccount::persist().await?;

    allow_role_grants("coordinators").await?;
    assign_role(&actor, "coordinators").await?;

    db::table("role_grant_rules")
        .insert(db::values! {source:"coordinators",target:"reviewers"})
        .await?;

    let path = format!("/api/users/{}/roles", target.id);
    let grant = || app.post(&path).acting_as(&actor).json(json!({"role":"reviewers"}));

    // Snapshot eligibility so a deleted account can reach the assignment's foreign-key check.
    db::query!("CREATE TEMP TABLE role_grant_recipients AS SELECT id FROM users")
        .unprepared()
        .await?;

    db::query!("ALTER TABLE user_roles ADD CONSTRAINT allowed_role CHECK (role <> 'reviewers')")
        .unprepared()
        .await?;

    grant().await.assert_internal_server_error();

    db::query!("ALTER TABLE user_roles DROP CONSTRAINT allowed_role")
        .unprepared()
        .await?;

    db::table("users").filter(db::col("id").eq(target.id)).delete().await?;

    grant().await.assert_not_found();

    app.assert_database_missing("user_roles", json!({"user_id":target.id}))
        .await;

    Ok(())
}

/// Grants with extra fields fail before creating or changing an assignment, even on retry.
#[laravel::test(app = common::create)]
async fn extra_grant_fields_leave_assignments_unchanged(app: Application) -> laravel::Result<()> {
    let grantor = TestAccount::persist().await?;
    let recipient = TestAccount::persist().await?;
    let other = TestAccount::persist().await?;

    allow_role_grants("coordinators").await?;
    assign_role(&grantor, "coordinators").await?;

    db::table("role_grant_rules")
        .insert(db::values! { source: "coordinators", target: "reviewers" })
        .await?;

    let url = format!("/api/users/{}/roles", recipient.id);
    let conflicting_recipient = json!({ "role": "reviewers", "user_id": other.id });

    for (field, body) in [
        ("user_id", conflicting_recipient.clone()),
        ("actor_id", json!({ "role": "reviewers", "actor_id": other.id })),
        ("note", json!({ "role": "reviewers", "note": null })),
    ] {
        app.post(&url)
            .acting_as(&grantor)
            .json(body)
            .await
            .assert_unprocessable()
            .assert_invalid(&[field]);
    }

    let authority = json!({ "user_id": grantor.id, "role": "coordinators" });

    app.assert_database_count("user_roles", 1).await;
    app.assert_database_has("user_roles", &authority).await;

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({ "role": "reviewers" }))
        .await
        .assert_status(201);

    app.post(&url)
        .acting_as(&grantor)
        .json(conflicting_recipient)
        .await
        .assert_unprocessable()
        .assert_invalid(&["user_id"]);

    app.assert_database_count("user_roles", 2).await;
    app.assert_database_has("user_roles", authority).await;

    app.assert_database_has("user_roles", json!({ "user_id": recipient.id, "role": "reviewers" }))
        .await;

    Ok(())
}

/// A grantor needs a direct edge from the same role that supplies assignment authority.
#[laravel::test(app = common::management_app)]
async fn only_direct_rules_on_an_authorizing_role_allow_assignments(app: Application) -> laravel::Result<()> {
    let actor = account_with_role_management().await?;

    let grantor = TestAccount::persist().await?;
    let first = TestAccount::persist().await?;
    let second = TestAccount::persist().await?;

    for (key, permissions, targets) in [
        ("readers", vec![], vec![]),
        ("leads", vec!["roles.grant"], vec!["leads", "readers"]),
        ("agents", vec!["roles.grant"], vec!["leads"]),
        ("trainees", vec![], vec!["readers"]),
    ] {
        app.post("/api/roles")
            .acting_as(&actor)
            .json(json!({"key":key,"name":key,"permissions":permissions,"grantable_roles":targets}))
            .await
            .assert_status(201);
    }

    assign_role(&grantor, "agents").await?;
    assign_role(&grantor, "trainees").await?;
    assign_role(&grantor, "readers").await?;

    let url = format!("/api/users/{}/roles", first.id);

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({"role":"readers"}))
        .await
        .assert_forbidden();

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({ "role": "readers", "user_id": second.id }))
        .await
        .assert_forbidden();

    app.assert_database_missing("user_roles", json!({"user_id":first.id}))
        .await;

    app.patch("/api/roles/leads")
        .acting_as(&actor)
        .json(json!({"name":"Team leads","grantable_roles":["agents","leads","readers"]}))
        .await
        .assert_ok();

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({"role":"leads"}))
        .await
        .assert_status(201);

    app.post(format!("/api/users/{}/roles", second.id))
        .acting_as(&first)
        .json(json!({"role":"leads"}))
        .await
        .assert_status(201);

    app.post(&url)
        .acting_as(&first)
        .json(json!({"role":"leads"}))
        .await
        .assert_forbidden();

    app.patch("/api/roles/agents")
        .acting_as(&actor)
        .json(json!({"grantable_roles":[]}))
        .await
        .assert_ok();

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({"role":"leads"}))
        .await
        .assert_forbidden();

    app.assert_database_has("user_roles", json!({"user_id":first.id,"role":"leads"}))
        .await;

    app.assert_database_has("user_roles", json!({"user_id":second.id,"role":"leads"}))
        .await;

    Ok(())
}

/// Authentication and permission checks precede decoding an overflowing recipient ULID.
#[laravel::test(app = common::create)]
async fn grant_permission_precedes_recipient_decoding(app: Application) -> laravel::Result<()> {
    let grantor = TestAccount::persist().await?;

    let url = "/api/users/80000000000000000000000000/roles";
    let body = json!({ "role": "reviewers" });

    app.post(url).json(&body).await.assert_unauthorized();

    assign_role(&grantor, "coordinators").await?;

    app.post(url).acting_as(&grantor).json(&body).await.assert_forbidden();

    allow_role_grants("coordinators").await?;

    app.post(url).acting_as(&grantor).json(&body).await.assert_not_found();

    app.assert_database_count("user_roles", 1).await;

    app.assert_database_has("user_roles", json!({ "user_id": grantor.id, "role": "coordinators" }))
        .await;

    Ok(())
}

/// A direct rule for the requested role still cannot authorize a self-grant.
#[laravel::test(app = common::create)]
async fn grantors_cannot_grant_roles_to_themselves(app: Application) -> laravel::Result<()> {
    let grantor = TestAccount::persist().await?;

    allow_role_grants("coordinators").await?;

    assign_role(&grantor, "coordinators").await?;

    db::table("role_grant_rules")
        .insert(db::values! { source: "coordinators", target: "reviewers" })
        .await?;

    let url = format!("/api/users/{}/roles", grantor.id);

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({ "user_id": null }))
        .await
        .assert_forbidden()
        .assert_json_missing_path("errors");

    app.post(&url)
        .acting_as(&grantor)
        .json(json!({ "role": "reviewers" }))
        .await
        .assert_forbidden();

    app.assert_database_missing("user_roles", json!({ "user_id": grantor.id, "role": "reviewers" }))
        .await;

    Ok(())
}

/// Invalid grants report the offending field or the missing recipient without storing a role.
#[laravel::test(app = common::create)]
async fn grants_require_a_known_role_and_existing_recipient(app: Application) -> laravel::Result<()> {
    let grantor = TestAccount::persist().await?;

    allow_role_grants("coordinators").await?;

    assign_role(&grantor, "coordinators").await?;

    let target = TestAccount::persist().await?;

    let url = format!("/api/users/{}/roles", target.id);

    for invalid in [
        json!({ "role": "owner" }),
        json!({ "role": "night\0auditor" }),
        json!({}),
    ] {
        app.post(&url)
            .acting_as(&grantor)
            .json(invalid)
            .await
            .assert_status(422)
            .assert_invalid(&["role"]);
    }

    db::table("users").filter(db::col("id").eq(target.id)).delete().await?;

    for missing_recipient in [url.as_str(), "/api/users/42/roles"] {
        app.post(missing_recipient)
            .acting_as(&grantor)
            .json(json!({ "role": "reviewers", "user_id": grantor.id }))
            .await
            .assert_not_found();
    }

    app.assert_database_count("user_roles", 1).await;

    Ok(())
}
