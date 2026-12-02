//! The welcome page served at the site root.

use laravel::inertia::{self, Page, props};

/// Renders the welcome page with the installed Laravel version.
pub async fn show() -> Page {
    inertia::render("Welcome", props! { laravelVersion => laravel::VERSION })
}
