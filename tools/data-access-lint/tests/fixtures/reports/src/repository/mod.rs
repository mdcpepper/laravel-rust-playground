//! Reports use the standard workspace repository layout.

/// Attempt a read from a new workspace member.
#[cfg(feature = "violations")]
pub fn read(builder: laravel::db::Builder) {
    let _ = statements::reports(builder).count();
}

/// Helpers may share builders within storage.
#[cfg(feature = "violations")]
mod statements {
    /// Build a query for the repository.
    pub(super) fn reports(builder: laravel::db::Builder) -> laravel::db::Builder {
        builder.limit(10)
    }
}

/// Attempt to expose a query beyond storage.
#[cfg(feature = "violations")]
pub(crate) fn report_query(builder: laravel::db::Builder) -> laravel::db::Builder {
    statements::reports(builder)
}
