//! Test fixtures for code that consumes role-based permits.

use laravel::str::Ulid;
use mockall::predicate::eq;

pub use crate::authorization::check_permit;
use crate::{Role, RolesService, repository::MockRolesRepository};

#[cfg(test)]
pub(crate) mod fixtures;

/// Supplies one lookup of the given account's roles through a mock repository.
#[must_use]
pub fn with_roles(user_id: Ulid, roles: Vec<Role>) -> RolesService {
    RolesService::with_repository(roles_for(user_id, roles))
}

/// Expects a single lookup of the authenticated account's roles.
pub(crate) fn roles_for(user_id: Ulid, roles: Vec<Role>) -> MockRolesRepository {
    let mut repository = MockRolesRepository::new();

    repository
        .expect_account_roles()
        .with(eq(user_id))
        .once()
        .return_once(move |_| Ok(roles));

    repository
}
