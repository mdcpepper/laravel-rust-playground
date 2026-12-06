//! Transactional operations for role definitions, permissions, grants, and revocations.

use crate::repository::DatabaseRolesRepository;

mod console;
mod definitions;
mod grants;
mod permissions;
mod revocation;

/// Manages role definitions, resolves account permissions and assigns roles in PostgreSQL.
///
/// # Bootstrap role management from the console
///
/// The host discovers `roles:bootstrap` as a console command for operator
/// recovery. The import below fails because the service module is private.
/// An application handler acting for a signed-in user should request a
/// [grant permit](crate::Permit) and call `grant_role` on its injected service.
///
/// ```compile_fail,E0603
/// use roles::service::console::bootstrap;
/// ```
pub type RolesService = Service<DatabaseRolesRepository>;

/// Authorizes role management and assignments using the selected repository.
#[derive(Debug, Default)]
pub struct Service<R> {
    /// Storage for role definitions and assignments.
    pub(crate) repository: R,
}
