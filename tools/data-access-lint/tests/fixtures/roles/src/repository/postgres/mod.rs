//! Grant persistence in PostgreSQL.

/// Build the role query after checking the proof.
pub fn read() {
    let _ = laravel::db::table("user_roles");
}

/// Hand an executable builder to the caller without checking a grant.
#[cfg(feature = "violations")]
pub(super) fn assignments() -> laravel::db::Builder {
    laravel::db::table("user_roles")
}

/// Hand a raw query to the caller without checking a grant.
#[cfg(feature = "violations")]
pub(super) fn role_count() -> laravel::db::Query<'static> {
    laravel::db::query!("SELECT COUNT(*) FROM roles")
}
