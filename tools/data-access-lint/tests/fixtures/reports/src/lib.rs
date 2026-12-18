//! A workspace member with no special configuration in the lint.

#[cfg(feature = "violations")]
pub mod repository;

/// A public model consumed by a different workspace package.
#[laravel::model::model]
pub struct Report {
    /// Report identifier.
    pub id: i64,
}
