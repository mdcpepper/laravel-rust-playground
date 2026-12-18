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
