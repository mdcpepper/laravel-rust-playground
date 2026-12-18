//! A user model with unrestricted operations to exercise the lint.

pub mod handler;
pub mod repository;

/// Invitation handling contains one narrowly trusted writer.
pub mod invitations {
    pub mod acceptance;
}

#[path = "../database/seeders/mod.rs"]
pub mod seeders;

#[path = "../database/migrations/register_permission.rs"]
pub mod register_permission;

/// A similarly named folder under src has no setup privileges.
#[cfg(feature = "violations")]
pub mod database {
    pub mod migrations;
    pub mod seeders;
}

/// Cross-file re-exports, including renamed functions and macros.
pub mod facade {
    pub use kernel::query_file as checked;
    pub use laravel::db::*;
    pub use sqlx::{Executor, QueryBuilder as Builder, query_as as read};
}
