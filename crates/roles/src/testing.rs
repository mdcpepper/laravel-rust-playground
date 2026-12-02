//! Test fixtures for code that consumes role-based permits.

use laravel::str::Ulid;
use mockall::predicate::eq;

pub use crate::permit::request_user;
use crate::{Role, RolesService, repository::MockRolesRepository};

#[cfg(test)]
pub(crate) mod fixtures;

/// Supplies one lookup of the given account's roles through a mock repository.
#[must_use]
pub fn with_roles(user_id: Ulid, roles: Vec<Role>) -> RolesService {
    let mut repository = MockRolesRepository::new();

    repository
        .expect_account_roles()
        .with(eq(user_id))
        .once()
        .return_once(move |_| Ok(roles));

    RolesService::with_repository(repository)
}
