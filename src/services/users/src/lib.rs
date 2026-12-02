//! User accounts, their model factory, and the migrations for users and sessions.

mod user;

use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use user::{User, UserFactory};

/// Registers the users and sessions migration with the application.
#[derive(Debug)]
pub struct UsersServiceProvider;

impl ServiceProvider for UsersServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.migrations().add(laravel::db::migrations!("database/migrations"));
    }
}
