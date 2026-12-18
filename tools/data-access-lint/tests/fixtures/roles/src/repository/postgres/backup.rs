//! The backup adapter is outside the PostgreSQL module.

/// Attempt to change the grant table directly.
pub fn grant() {
    let _ = laravel::db::table("user_roles").delete();
}
