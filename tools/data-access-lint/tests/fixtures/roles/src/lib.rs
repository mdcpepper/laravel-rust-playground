//! Only the PostgreSQL adapter can access role assignments.

/// The repository contract also contains adapters outside the trusted module.
pub mod repository {
    pub mod postgres;

    /// A similar module name confers no trust.
    #[cfg(feature = "violations")]
    pub mod postgres_backup {
        /// Attempt to change the grant table directly.
        pub fn grant() {
            let _ = laravel::db::table("user_roles").delete();
        }
    }
}
