//! The authorization policy for revoking an individual role assignment.

use laravel::{routing::Params, str::Ulid};

use super::parse_account;
use crate::{ManageRoles, Policy, RoleKey, UserPermissions};

/// Management authority to revoke one live assignment, including the manager's own.
/// The service takes the actor, recipient and role from the issued permit.
/// To remove a different assignment, authorize that recipient and role together.
///
/// ```compile_fail,E0594
/// # use roles::{Permit, RevokeRole, RoleKey};
/// fn redirect(mut permit: Permit<RevokeRole>) {
///     permit.role = RoleKey::new("another");
/// }
/// ```
///
/// A grant permit cannot authorize a revocation.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{GrantRoles, Permit, RolesService};
/// # async fn revoke(service: &RolesService, permit: &Permit<GrantRoles>, tx: &mut AnyTransaction<'_>) {
/// service.revoke_role(permit, tx).await;
/// # }
/// ```
#[derive(Debug)]
pub struct RevokeRole {
    /// Manager who approved the revocation.
    pub actor_id: Ulid,

    /// Account whose assignment may be removed.
    pub recipient_id: Ulid,

    /// Stable key of the assignment to remove.
    pub role: RoleKey,
}

impl Policy for RevokeRole {
    type Input = laravel::Result<Params<(String, RoleKey)>>;
    type Target = Self;

    async fn authorize(actor: &UserPermissions, input: Self::Input) -> laravel::Result<Self> {
        let manager = ManageRoles::authorize(actor, ()).await?;

        let Params((recipient, role)) = input?;

        let recipient_id = parse_account(&recipient).map_err(|_invalid_ulid| laravel::abort(404))?;

        if !role.is_valid() {
            return Err(laravel::abort(404));
        }

        Ok(Self {
            actor_id: manager.actor_id,
            recipient_id,
            role,
        })
    }
}
