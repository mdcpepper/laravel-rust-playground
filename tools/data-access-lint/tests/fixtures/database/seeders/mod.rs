//! Package seeders may set up data directly.

/// Build a setup query.
pub fn seed() {
    let _ = laravel::db::table("users");
}
