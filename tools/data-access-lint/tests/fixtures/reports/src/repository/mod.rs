//! A repository name alone grants no access to protected tables.

/// Attempt a read from a new workspace member.
pub fn read() {
    let _ = laravel::db::table("users").count();
}
