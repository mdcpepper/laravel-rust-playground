//! Account roles and the permissions they grant.

use laravel::{Enum, auth::Authorizable, routing::Params, str::Ulid};
use serde::{Deserialize, Serialize};

use crate::{AccountRoles, IsManager, Permit, Policy, Requirement};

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
        IsManager::is_satisfied_by(&actor.roles)
    }

    /// Managers may assign roles to accounts other than their own.
    pub fn grant(actor: &AccountRoles, recipient: Ulid) -> bool {
        Self::grant_any(actor) && actor.id != recipient
    }
}

/// A role grant authorized for a specific recipient.
#[derive(Debug)]
pub struct GrantRoles;

impl Policy for GrantRoles {
    type Actor = AccountRoles;
    type Input = laravel::Result<Params<Ulid>>;
    type Target = Ulid;

    async fn authorize(actor: &AccountRoles, input: Self::Input) -> laravel::Result<Ulid> {
        let recipient = match input {
            Ok(Params(recipient)) => recipient,
            Err(error) => {
                actor.authorize(RolePolicy::grant_any, ()).await?;
                return Err(error);
            }
        };
        actor.authorize(RolePolicy::grant, recipient).await?;
        Ok(recipient)
    }
}

/// Proof of a manager's authority to grant roles to the authorized recipient.
pub type GrantRolePermit = Permit<GrantRoles>;
