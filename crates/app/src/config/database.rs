//! Database connections available to the application.

use laravel::config::{
    self, Env,
    database::{ConnectionConfig, Database},
};

/// Registers the local PostgreSQL connection and applies environment overrides.
#[config::section]
fn database(env: &Env) -> Database {
    let mut database = Database::from_env(env);

    database
        .add_connection(
            "postgres",
            ConnectionConfig::new("postgres://laravel_app@127.0.0.1:5433/laravel"),
        )
        .apply_env(env);

    database
}
