//! Fixture repositories can build and execute queries directly.

/// Read the number of stored reports.
pub async fn count() -> laravel::Result<u64> {
    Ok(laravel::db::table("reports").count().await?)
}

/// The caller must not receive a query it can execute.
#[cfg(feature = "violations")]
pub fn reports() -> laravel::db::Builder {
    laravel::db::table("reports")
}
