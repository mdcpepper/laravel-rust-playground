//! Public documentation routes on the application host.

pub mod common;

use laravel::testing::prelude::*;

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

    let documented: BTreeSet<_> = document["paths"]
        .as_object()
        .expect("OpenAPI paths")
        .iter()
        .flat_map(|(path, item)| {
            item.as_object()
                .expect("OpenAPI path item")
                .keys()
                .map(|method| (path.as_str(), method.to_owned()))
        })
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
