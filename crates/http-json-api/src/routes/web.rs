//! Browser routes and the fallback for unknown paths.

use laravel::prelude::*;

use crate::http::handlers::welcome;

/// Maps the site root to the welcome page and returns 404 for unmatched routes.
pub fn routes(route: &mut Router) {
    route.get("/", welcome::show);

    route.fallback(async || laravel::abort(404));
}
