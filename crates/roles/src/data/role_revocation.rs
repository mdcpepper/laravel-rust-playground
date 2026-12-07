//! The authorization policy for revoking an individual role assignment.

use kernel::parse_ulid;
use laravel::{routing::Params, str::Ulid};

use crate::{ManageRoles, Permission, Policy, RoleKey, UserPermissions};

/// Authority to revoke one live assignment with `roles.manage`, including the actor's own.
/// The action takes the actor, recipient and role from the issued permit.
/// To remove a different assignment, authorize that recipient and role together.
///
/// ```compile_fail,E0594
/// # use roles::{Permit, RevokeRole, RoleKey};
/// async fn redirect(permit: &Permit<RevokeRole>) -> laravel::Result<()> {
///     permit.target()?.role = RoleKey::new("another");
///
///     Ok(())
/// }
/// ```
///
/// A grant permit cannot authorize a revocation.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{GrantRoles, Permit, RevokeRoleAction};
/// # async fn revoke(action: &RevokeRoleAction, permit: &Permit<GrantRoles>, tx: &mut AnyTransaction<'_>) {
/// action.execute(permit, tx).await;
/// # }
/// ```
#[derive(Debug)]
pub struct RevokeRole {
    /// Account authorized to revoke the assignment.
    pub actor_id: Ulid,

    /// Account whose assignment may be removed.
    pub recipient_id: Ulid,

    /// Stable key of the assignment to remove.
    pub role: RoleKey,
}

impl Policy for RevokeRole {
    const PERMISSION: Permission = ManageRoles::PERMISSION;

    type Input = laravel::Result<Params<(String, RoleKey)>>;
    type Target = Self;

    fn authorize_target(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self>> + Send {
        std::future::ready(input.and_then(|Params((recipient, role))| {
            let recipient_id = parse_ulid(&recipient).map_err(|_invalid_ulid| laravel::abort(404))?;

            if !role.is_valid() {
                return Err(laravel::abort(404));
            }

            Ok(Self {
                actor_id: actor.id(),
                recipient_id,
                role,
            })
        }))
    }
}
