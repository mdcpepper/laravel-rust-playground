//! Account roles and the permissions they grant.

use laravel::{Enum, str::Ulid};
use serde::{Deserialize, Serialize};

use crate::{AccountRoles, All, DifferentRecipient, IsManager, Permit};

/// Roles that can be assigned independently to an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Enum, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "varchar", rename_all = "snake_case")]
pub enum Role {
    /// A member of staff.
    Staff,

    /// May grant roles to other accounts and holds the directory listing permission.
    Manager,
}

/// Operations granted by an account's roles.
#[derive(Clone, Copy)]
pub(crate) enum Permission {
    /// Read the paginated user directory.
    ListUsers,
}

impl Role {
    /// Checks the permissions granted by this role.
    pub(crate) fn grants(self, permission: Permission) -> bool {
        matches!((self, permission), (Self::Manager, Permission::ListUsers))
    }
}

/// Policies governing assignment of roles to accounts.
#[derive(Debug)]
pub struct RolePolicy;

#[laravel::auth::policy]
impl RolePolicy {
    /// Only managers may access role assignment routes.
    pub fn grant_any(actor: &AccountRoles) -> bool {
        GrantRoles::allows_actor(actor)
    }

    /// Managers may assign roles to accounts other than their own.
    pub fn grant(actor: &AccountRoles, recipient: Ulid) -> bool {
        GrantRoles::allows_recipient(actor, recipient)
    }
}

/// Granting a role requires a manager acting on another account.
pub type GrantRoles = All<IsManager, DifferentRecipient>;

/// Proof of a manager's authority to grant roles to the authorized recipient.
///
/// A manager-only permit cannot authorize a grant.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{IsManager, Permit, Role, RolesService};
/// # async fn grant(service: &RolesService, manager: &Permit<IsManager>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
/// service.grant_role(manager, tx, Role::Staff).await?;
/// # Ok(())
/// # }
/// ```
///
/// A different recipient does not confer manager authority.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{All, DifferentRecipient, IsStaff, Permit, Role, RolesService};
/// # async fn grant(service: &RolesService, staff: &Permit<All<IsStaff, DifferentRecipient>>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
/// service.grant_role(staff, tx, Role::Staff).await?;
/// # Ok(())
/// # }
/// ```
pub type GrantRolePermit = Permit<GrantRoles>;

#[cfg(test)]
mod tests {
    use laravel::str::ulid;

    use super::{AccountRoles, Role, RolePolicy};

    /// Grant access depends on both the actor's role and the selected recipient.
    #[test]
    fn grant_policy_requires_a_manager_and_a_different_recipient() {
        let actor_id = ulid();
        let other_id = ulid();

        for (role, may_grant) in [(Role::Staff, false), (Role::Manager, true)] {
            let actor = AccountRoles {
                id: actor_id,
                roles: vec![role],
            };
            assert_eq!(RolePolicy::grant_any(&actor), may_grant, "role {role:?}");
            assert_eq!(RolePolicy::grant(&actor, other_id), may_grant, "role {role:?}");
            assert!(!RolePolicy::grant(&actor, actor_id), "self-grant for {role:?}");
        }
    }
}
