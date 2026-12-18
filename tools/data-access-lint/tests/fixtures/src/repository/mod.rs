//! The storage module may query accounts.

#[cfg(feature = "violations")]
#[path = "../export.rs"]
pub mod export;

pub use authentication::user::User;

/// An account model with a different Rust name.
#[laravel::model::model(table = "users")]
pub struct DirectoryRecord {
    /// Account key.
    pub id: i64,
}

/// Model the package's private authentication modules.
mod authentication {
    /// The fixture exposes a queryable identity for regression testing.
    pub mod user {
        /// Account record.
        #[laravel::model::model]
        pub struct User {
            /// Account key.
            pub id: i64,

            /// Display name.
            pub name: String,
        }
    }
}

/// Querying in a trusted module is allowed.
pub fn list() {
    let _ = User::query();
    let _ = laravel::db::table("users");
}
