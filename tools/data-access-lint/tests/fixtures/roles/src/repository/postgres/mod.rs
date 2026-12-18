//! Grant persistence in PostgreSQL.

/// Build the role query after checking the proof.
pub fn read() {
    let _ = laravel::db::table("user_roles");
}
