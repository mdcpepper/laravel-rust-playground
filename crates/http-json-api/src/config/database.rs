//! Database connections available to the application.

use laravel::config::database::{ConnectionConfig, Database};
use laravel::config::{self, Env};

/// Registers the local PostgreSQL connection and applies environment overrides.
#[config::section]
fn database(env: &Env) -> Database {
    let mut database = Database::from_env(env);

    database
        .add_connection(
            "postgres",
            ConnectionConfig::new("postgres://postgres@127.0.0.1/laravel"),
        )
        .apply_env(env);

    database
}
