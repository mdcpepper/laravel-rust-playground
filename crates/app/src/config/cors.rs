//! Cross-origin request settings for API routes.

use laravel::{
    config::{
        self,
        cors::{Allowed, Cors},
    },
    time::ToSpan,
};

/// Allows cross-origin API requests from any origin without credentials.
#[config::section]
fn cors() -> Cors {
    Cors {
        paths: vec!["api/*".to_owned()],
        methods: Allowed::Any,
        origins: Allowed::Any,
        origin_patterns: Vec::new(),
        headers: Allowed::Any,
        exposed_headers: Vec::new(),
        max_age: Some(0.seconds().into()),
        credentials: false,
    }
}
