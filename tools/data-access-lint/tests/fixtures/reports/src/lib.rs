//! A workspace member with no special configuration in the lint.

pub mod repository;

/// Sharing a directory with storage does not grant access to a sibling module.
#[cfg(feature = "violations")]
#[path = "repository/export.rs"]
pub mod export;

/// A public model consumed by a different workspace package.
#[laravel::model::model]
pub struct Report {
    /// Report identifier.
    pub id: i64,
}
