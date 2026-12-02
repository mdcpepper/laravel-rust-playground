//! Account roles and the permissions they grant.

use laravel::{Enum, str::Ulid};
use serde::{Deserialize, Serialize};

use crate::{AccountRoles, GrantRoles, Requirement};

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
enum Permission {
    /// Read the paginated user directory.
    ListUsers,
}

impl Role {
    /// Checks the permissions granted by this role.
    fn grants(self, permission: Permission) -> bool {
        matches!((self, permission), (Self::Manager, Permission::ListUsers))
    }
}

/// Requires explicit staff membership.
#[derive(Debug)]
pub enum IsStaff {}

impl Requirement for IsStaff {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.contains(&Role::Staff)
    }
}

/// Requires the manager role.
#[derive(Debug)]
pub enum IsManager {}

impl Requirement for IsManager {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.contains(&Role::Manager)
    }
}

/// Requires a role that grants the directory listing permission.
#[derive(Debug)]
pub enum CanListUsers {}

impl Requirement for CanListUsers {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.iter().any(|role| role.grants(Permission::ListUsers))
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
