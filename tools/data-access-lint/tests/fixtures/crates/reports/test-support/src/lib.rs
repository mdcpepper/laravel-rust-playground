//! Shared fixtures are ordinary libraries even when only tests depend on them.

pub mod repository;

/// A test host still cannot access the database outside its repository.
#[cfg(feature = "violations")]
pub fn setup() {
    let _ = laravel::db::table("reports").count();
}
