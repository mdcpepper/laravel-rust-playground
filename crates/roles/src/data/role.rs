//! Account roles and the permissions they grant.

use laravel::{Enum, str::Ulid};
use serde::{Deserialize, Serialize};
use strum::VariantArray;

use crate::{AccountRoles, All, DifferentRecipient, Requirement};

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

/// Operations that can be granted to a role in the permission catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::VariantArray)]
pub enum Permission {
    /// Read the paginated user directory.
    ListUsers,

    /// Assign roles to another account.
    GrantRoles,
}

impl Permission {
    /// The stable key used by the database catalog.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::ListUsers => "users.list",
            Self::GrantRoles => "roles.grant",
        }
    }

    /// Decodes a catalog key, rejecting permissions unknown to this build.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|permission| permission.key() == key)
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
        roles.contains(&Role::Manager)
    }
}

/// Granting a role requires a manager acting on another account.
type RoleGrantGuard = All<IsManager, DifferentRecipient>;

/// Policies governing assignment of roles to accounts.
#[derive(Debug)]
pub struct RolePolicy;

#[expect(
    clippy::let_underscore_must_use,
    reason = "the policy macro discards its compile-time Send check closure"
)]
#[laravel::auth::policy]
impl RolePolicy {
    /// Checks a typed permission against the account's current assignments.
    ///
    /// # Errors
    ///
    /// Propagates lookup and decoding errors before making an authorization decision.
    pub async fn has_permission(actor: &AccountRoles, permission: Permission) -> laravel::Result<bool> {
        let service = laravel::resolve::<crate::RolesService>().await?;
        let permissions = service.permissions(actor.id).await?;

        Ok(permissions.contains(&permission))
    }

    /// Only managers may access role assignment routes.
    pub fn grant_any(actor: &AccountRoles) -> bool {
        RoleGrantGuard::allows_actor(actor)
    }

    /// Managers may assign roles to accounts other than their own.
    pub fn grant(actor: &AccountRoles, recipient: Ulid) -> bool {
        RoleGrantGuard::allows_recipient(actor, recipient)
    }
}

#[cfg(test)]
mod tests {
    use laravel::{auth::Authorizable, http::StatusCode, routing::Params, str::ulid};

    use crate::{
        GrantRoles,
        testing::{fixtures::TestAccount, request_user},
    };

    use super::{AccountRoles, Role, RolePolicy};

    /// Permission checks use the account lookup supplied by the registered roles service.
    #[laravel::test(app = crate::testing::fixtures::roles_app)]
    async fn permission_policy_uses_the_registered_roles_service(app: laravel::Application) -> laravel::Result<()> {
        let actor = AccountRoles {
            id: ulid(),
            roles: vec![],
        };
        let mut repository = crate::repository::MockRolesRepository::new();
        repository
            .expect_account_permissions()
            .with(mockall::predicate::eq(actor.id))
            .once()
            .return_once(|_| Ok(vec![super::Permission::ListUsers]));
        app.swap(crate::RolesService::with_repository(repository));

        actor
            .authorize(RolePolicy::has_permission, super::Permission::ListUsers)
            .await
    }

    /// The grant policy and permit agree on the role and the exact recipient.
    #[laravel::test]
    async fn grant_policy_requires_a_manager_and_a_different_recipient() -> laravel::Result<()> {
        let account = TestAccount::new();

        let other_id = ulid();

        let forbidden = Err(StatusCode::FORBIDDEN);

        for (roles, expected_for_other) in [
            (vec![], forbidden),
            (vec![Role::Staff], forbidden),
            (vec![Role::Manager], Ok((account.id, other_id))),
            (vec![Role::Staff, Role::Manager], Ok((account.id, other_id))),
        ] {
            let actor = request_user(account.clone(), roles);

            let membership: &AccountRoles = actor.as_ref();

            let may_grant = membership.can(RolePolicy::grant_any, ()).await?;

            assert_eq!(
                may_grant,
                expected_for_other.is_ok(),
                "grant_any for {:?}",
                actor.roles()
            );

            let malformed = actor.permit::<GrantRoles>(Err(laravel::abort(404))).await;

            let status = if may_grant {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            };

            assert_eq!(
                malformed.err().map(|e| e.status()),
                Some(status),
                "malformed recipient for {:?}",
                actor.roles()
            );

            for (recipient, expected) in [(account.id, forbidden), (other_id, expected_for_other)] {
                let policy = membership
                    .authorize(RolePolicy::grant, recipient)
                    .await
                    .map(|()| (account.id, recipient))
                    .map_err(|e| e.status());

                let permit = actor
                    .permit::<GrantRoles>(Ok(Params(recipient)))
                    .await
                    .map(|permit| (permit.manager_id, permit.recipient_id))
                    .map_err(|e| e.status());

                assert_eq!(policy, expected, "policy for {:?} and {recipient}", actor.roles());
                assert_eq!(permit, policy, "permit for {:?} and {recipient}", actor.roles());
            }
        }

        Ok(())
    }
}
