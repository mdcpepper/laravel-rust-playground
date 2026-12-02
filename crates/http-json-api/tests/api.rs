//! Feature coverage for the API version endpoint.

use laravel::testing::prelude::*;

/// Checks that the version in the JSON response matches the linked framework.
#[laravel::test]
async fn the_api_reports_laravels_version(app: Application) {
    app.get("/api/version")
        .await
        .assert_ok()
        .assert_json(json!({ "laravel": laravel::VERSION }));
}
