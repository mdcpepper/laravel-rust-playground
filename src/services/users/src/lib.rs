mod user;

use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use user::{User, UserFactory};

pub struct UsersServiceProvider;

impl ServiceProvider for UsersServiceProvider {
    fn register(&self, app: &mut Registrar) {
        app.migrations().add(laravel::db::migrations!("database/migrations"));
    }
}
