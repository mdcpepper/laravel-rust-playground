//! Only the PostgreSQL adapter can access role assignments.

/// The repository contract also contains adapters outside the trusted module.
pub mod repository {
    pub mod postgres;

    /// Try to execute queries built inside the PostgreSQL adapter.
    #[cfg(feature = "violations")]
    pub fn run_outside_storage() {
        let _ = postgres::assignments().delete();
        let _ = postgres::assignments().count();
        let _ = postgres::role_count().scalar::<i64>();
        let _ = postgres::role_count().cursor();
    }

    /// A similar module name confers no trust.
    #[cfg(feature = "violations")]
    pub mod postgres_backup {
        /// Attempt to change the grant table directly.
        pub fn grant() {
            let _ = laravel::db::table("user_roles").delete();
        }
    }
}
