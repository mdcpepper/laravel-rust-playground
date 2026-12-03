//! Environment settings for external services.

use laravel::config::Section;

/// Sentry connection settings loaded from the environment.
#[derive(Debug, Clone, Section)]
pub struct Sentry {
    /// Optional Sentry project DSN used to report events.
    #[env("SENTRY_DSN")]
    pub dsn: Option<String>,
}
