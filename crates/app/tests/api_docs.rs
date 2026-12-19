//! Public documentation routes on the application host.

pub mod common;

use laravel::testing::prelude::*;
use serde_json::Value;
use test_accounts::Account;

/// All path, method and operation triples in the published reference.
fn operations(document: &Value) -> impl Iterator<Item = (&str, &str, &Value)> {
    document["paths"]
        .as_object()
        .expect("OpenAPI paths")
        .iter()
        .flat_map(|(path, item)| {
            item.as_object()
                .expect("OpenAPI path item")
                .iter()
                .map(move |(method, operation)| (path.as_str(), method.as_str(), operation))
        })
}

/// Visitors can open Stoplight and load the document it displays.
#[laravel::test(app = common::create)]
async fn visitors_can_open_api_docs(app: Application) {
    app.get("/api/docs")
        .await
        .assert_ok()
        .assert_header("content-type", "text/html; charset=utf-8")
        .assert_see_html("<elements-api")
        .assert_see_html("apiDescriptionUrl=\"/api/docs/openapi.json\"");
}

/// Every registered business operation can be found in the public document.
#[laravel::test(app = common::create)]
async fn openapi_matches_the_application_routes(app: Application) {
    use std::collections::BTreeSet;

    let response = app.get("/api/docs/openapi.json").await;

    let document = response
        .assert_ok()
        .assert_header("content-type", "application/json")
        .json();

    let registered: BTreeSet<_> = app
        .routes()
        .iter()
        .filter(|route| {
            route.uri.starts_with("/api/")
                && !matches!(
                    route.uri.as_str(),
                    "/api/docs" | "/api/docs/openapi.json" | "/api/{fallback}"
                )
        })
        .flat_map(|route| {
            route
                .methods
                .iter()
                .filter(|method| *method != "HEAD")
                .map(|method| (route.uri.as_str(), method.to_lowercase()))
        })
        .collect();

    let documented: BTreeSet<_> = operations(&document)
        .map(|(path, method, _)| (path, method.to_owned()))
        .collect();

    assert_eq!(documented, registered);

    let schemas = &document["components"]["schemas"];

    assert_eq!(schemas["Registration"]["properties"]["password"]["writeOnly"], true);
    assert_eq!(schemas["UserEmail"]["format"], "email");

    let paths = &document["paths"];
    let grant = &paths["/api/users/{user}/roles"]["post"]["responses"];

    for status in ["200", "201"] {
        assert_eq!(
            grant[status]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/UserRoleResource"
        );
    }

    assert_eq!(paths["/api/tokens"]["post"]["security"], json!([{"session": []}]));

    assert_eq!(
        paths["/api/users"]["get"]["security"],
        json!([{"session": []}, {"bearer": []}])
    );
}

/// Stoplight supplies its own headings for requests and responses.
#[laravel::test(app = common::create)]
async fn openapi_describes_each_operation_without_rustdoc_sections(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();

    for (path, method, operation) in operations(&document) {
        for field in ["summary", "description"] {
            let text = operation[field].as_str().unwrap_or_default();

            assert!(!text.trim().is_empty(), "{method} {path} needs a {field}");

            assert!(
                !text.lines().any(|line| line.trim_start().starts_with('#')),
                "{method} {path} contains a Markdown heading in its {field}"
            );
        }
    }
}

/// Check every declared request body, including optional input.
#[laravel::test(app = common::create)]
async fn openapi_includes_an_example_for_every_request_body(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();

    for (path, method, operation) in operations(&document) {
        if let Some(request) = operation.get("requestBody") {
            let label = format!("{method} {path} request");
            let request = resolve(&document, request, &label);
            assert_json_example(&document, request, &label);
        }
    }
}

/// Check each success status separately. Some successes, including the resend 202, have no body.
#[laravel::test(app = common::create)]
async fn openapi_includes_an_example_for_every_success_body(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();

    for (path, method, operation) in operations(&document) {
        for (status, response) in operation["responses"].as_object().expect("OpenAPI responses") {
            if !status.starts_with('2') {
                continue;
            }

            let label = format!("{method} {path} {status}");
            let response = resolve(&document, response, &label);
            if response.get("content").is_some() {
                assert_json_example(&document, response, &label);
            }
        }
    }
}

/// Read an inline definition or follow its local `$ref` to a shared component.
fn resolve<'a>(document: &'a Value, definition: &'a Value, label: &str) -> &'a Value {
    match definition["$ref"].as_str() {
        Some(reference) => reference
            .strip_prefix('#')
            .and_then(|pointer| document.pointer(pointer))
            .unwrap_or_else(|| panic!("{label} has an unresolved reference {reference}")),
        None => definition,
    }
}

/// Stoplight can take the example from the operation or from its shared body schema.
fn assert_json_example(document: &Value, body: &Value, label: &str) {
    let media = &body["content"]["application/json"];
    let schema = resolve(document, &media["schema"], label);
    assert!(schema.is_object(), "{label} needs a JSON schema");

    let example = media.get("example").unwrap_or(&schema["example"]);
    assert!(!example.is_null(), "{label} needs a JSON body example");

    if let Some(required) = schema["required"].as_array() {
        for field in required {
            let name = field.as_str().expect("required field name");
            assert!(example.get(name).is_some(), "{label} example is missing `{name}`");
        }
    }
}

/// Each error tab in Stoplight has a JSON body, including the field messages for failed validation.
#[laravel::test(app = common::create)]
async fn openapi_includes_a_body_example_for_every_error(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();

    for (path, method, operation) in operations(&document) {
        for (status, response) in operation["responses"].as_object().expect("OpenAPI responses") {
            if !status.starts_with(['4', '5']) {
                continue;
            }

            let media = &response["content"]["application/json"];
            let example = &media["example"];
            let label = format!("{method} {path} {status}");

            assert!(media["schema"].is_object(), "{label} needs a schema");
            assert!(example["message"].is_string(), "{label} needs an example message");

            if status == "422" {
                let fields = example["errors"].as_object().expect("field errors");
                assert!(!fields.is_empty(), "{label} needs field errors");
                assert!(fields.values().all(|messages| messages[0].is_string()), "{label}");
            }
        }
    }
}

/// Clients receive different messages for missing credentials, insufficient permissions and invalid input.
#[laravel::test(app = common::create)]
async fn openapi_error_examples_match_http_responses(app: Application) -> laravel::Result<()> {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();
    let example = |path: &str, method: &str, status: &str| {
        &document["paths"][path][method]["responses"][status]["content"]["application/json"]["example"]
    };

    app.get("/api/permissions")
        .await
        .assert_unauthorized()
        .assert_exact_json(example("/api/permissions", "get", "401"));

    let login = Account::verified().create().await?.sign_in(&app).await?;
    app.get("/api/permissions")
        .with_cookies_from(&login)
        .await
        .assert_forbidden()
        .assert_exact_json(example("/api/permissions", "get", "403"));

    app.post("/api/register")
        .with_cookies_from(&login)
        .json(json!({}))
        .await
        .assert_forbidden()
        .assert_exact_json(example("/api/register", "post", "403"));

    app.delete("/api/tokens/invalid")
        .with_cookies_from(&login)
        .await
        .assert_not_found()
        .assert_exact_json(example("/api/tokens/{token}", "delete", "404"));

    app.freeze_time();
    let invalid = json!({"name": "Alex", "email": "alex@example.com", "password": "short"});
    for _ in 0..5 {
        app.post("/api/register")
            .json(&invalid)
            .await
            .assert_unprocessable()
            .assert_exact_json(example("/api/register", "post", "422"));
    }

    app.post("/api/register")
        .json(&invalid)
        .await
        .assert_status(429)
        .assert_exact_json(example("/api/register", "post", "429"));

    Ok(())
}

/// Both role listings and the permission catalog describe their page queries and item types.
#[laravel::test(app = common::create)]
async fn openapi_describes_the_role_and_permission_pages(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();
    let schemas = &document["components"]["schemas"];

    for (path, name) in [
        ("/api/roles", "PageSchema_RoleResource"),
        ("/api/roles/grantable", "PageSchema_RoleResource"),
        ("/api/permissions", "PageSchema_String"),
    ] {
        let listing = &document["paths"][path]["get"];
        let schema = &listing["responses"]["200"]["content"]["application/json"]["schema"];
        let fields = &schemas[name]["properties"];

        assert_eq!(listing["parameters"][0]["name"], "page");
        assert_eq!(listing["parameters"][0]["in"], "query");
        assert_eq!(schema["$ref"], format!("#/components/schemas/{name}"), "{path}");
        assert_eq!(fields["links"]["items"]["$ref"], "#/components/schemas/PageLink");
        assert_eq!(fields["total"]["type"], "integer");
    }

    assert_eq!(
        schemas["PageSchema_String"]["properties"]["data"]["items"]["type"],
        "string"
    );
    let permissions = &document["paths"]["/api/permissions"]["get"];
    let example = &permissions["responses"]["200"]["content"]["application/json"]["example"];

    assert_eq!(example["current_page"], 1);
    assert!(example["data"].as_array().unwrap().contains(&json!("roles.manage")));
    assert!(
        permissions["responses"]["403"]["description"]
            .as_str()
            .unwrap()
            .contains("roles.manage")
    );

    let fields = &schemas["PageSchema_RoleResource"]["properties"];
    assert_eq!(
        fields["data"]["items"]["properties"]["grantable_roles"]["type"],
        "array"
    );
}

/// The published user page keeps its resource references and nullable metadata.
#[laravel::test(app = common::create)]
async fn openapi_describes_the_user_page(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();
    let listing = &document["paths"]["/api/users"]["get"]["responses"]["200"];
    let schemas = &document["components"]["schemas"];
    let page = &schemas["UserListPage"];
    let fields = &page["properties"];

    assert_eq!(
        listing["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/UserListPage"
    );
    assert_eq!(fields["data"]["items"]["$ref"], "#/components/schemas/UserResource");
    assert_eq!(fields["links"]["items"]["$ref"], "#/components/schemas/PageLink");
    assert_eq!(schemas["UserResource"]["properties"]["name"]["type"], "string");
    assert_eq!(schemas["PageLink"]["properties"]["active"]["type"], "boolean");

    for field in ["from", "to", "next_page_url", "prev_page_url"] {
        assert!(
            page["required"]
                .as_array()
                .is_some_and(|keys| keys.contains(&json!(field))),
            "{field} is required"
        );
        assert!(
            fields[field]["type"]
                .as_array()
                .is_some_and(|types| types.contains(&json!("null"))),
            "{field} is nullable"
        );
    }
}

/// Discovery accepts only the global session and returns both IDs in the standard page.
#[laravel::test(app = common::create)]
async fn openapi_describes_browser_tenancy_discovery(app: Application) {
    let response = app.get("/api/docs/openapi.json").await;
    let document = response.assert_ok().json();
    let operation = &document["paths"]["/api/tenancies"]["get"];
    let schemas = &document["components"]["schemas"];
    let fields = &schemas["PageSchema_TenancyResource"]["properties"];
    let item = &fields["data"]["items"]["properties"];

    assert_eq!(operation["security"], json!([{"session": []}]));
    assert_eq!(operation["parameters"].as_array().unwrap().len(), 1);
    assert_eq!(operation["parameters"][0]["name"], "page");
    assert_eq!(operation["parameters"][0]["in"], "query");

    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/PageSchema_TenancyResource"
    );

    assert!(operation["responses"]["401"].is_object());
    assert!(operation["responses"]["403"].is_object());
    assert_eq!(fields["total"]["type"], "integer");
    assert_eq!(item["id"]["type"], "string");
    assert_eq!(item["tenant"]["$ref"], "#/components/schemas/TenantResource");
    assert_eq!(schemas["TenantResource"]["properties"]["id"]["type"], "string");
    assert_eq!(schemas["TenantResource"]["properties"]["name"]["type"], "string");
}
