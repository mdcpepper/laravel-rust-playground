//! Reports use the standard workspace repository layout.

/// Attempt a read from a new workspace member.
pub fn read() {
    let _ = statements::reports().count();
}

/// Helpers may share builders within storage.
mod statements {
    /// Build a query for the repository.
    pub(super) fn reports() -> laravel::db::Builder {
        laravel::db::table("reports")
    }
}

/// Attempt to expose a query beyond storage.
#[cfg(feature = "violations")]
pub(crate) fn report_query() -> laravel::db::Builder {
    statements::reports()
}
