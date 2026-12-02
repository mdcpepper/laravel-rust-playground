//! Feature coverage for the application's welcome page.

use laravel::testing::prelude::*;

/// Requests the site root through the web middleware and expects a successful response.
#[laravel::test]
async fn the_welcome_page_renders(app: Application) {
    app.get("/").await.assert_ok();
}
