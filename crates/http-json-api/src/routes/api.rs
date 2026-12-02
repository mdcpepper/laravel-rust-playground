//! Application routes mounted under `/api`.

use laravel::prelude::*;
use serde_json::json;

/// Registers the endpoint that reports the installed Laravel version.
pub fn routes(route: &mut Router) {
    route.get("/version", async || Json(json!({ "laravel": laravel::VERSION })));
}
