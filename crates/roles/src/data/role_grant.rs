//! Role grants, their authorized recipients, and the resulting assignments.

use laravel::{auth::Authorizable, routing::Params, str::Ulid};

use crate::{AccountRoles, All, IsManager, Permit, Policy, Requirement, Role};

/// The assignment returned after granting a role to an account.
#[derive(Debug)]
pub struct RoleGrantData {
    /// Account receiving the role.
    pub user_id: Ulid,

    /// The assigned role.
    pub role: Role,

    /// Whether this grant inserted a new assignment.
    pub created: bool,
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

/// Requires the recipient to be an account other than the actor.
#[derive(Debug)]
pub enum DifferentRecipient {}

impl DifferentRecipient {
    /// Compares the recipient with the authenticated account.
    fn is_satisfied_by(actor: &AccountRoles, recipient: Ulid) -> bool {
        actor.id != recipient
    }
}

impl<R: Requirement> All<R, DifferentRecipient> {
    /// Checks the actor's roles before resolving the recipient.
    pub(crate) fn allows_actor(actor: &AccountRoles) -> bool {
        R::is_satisfied_by(&actor.roles)
    }

    /// Checks the actor's roles and their relationship to this recipient.
    pub(crate) fn allows_recipient(actor: &AccountRoles, recipient: Ulid) -> bool {
        Self::allows_actor(actor) && DifferentRecipient::is_satisfied_by(actor, recipient)
    }
}

impl<R: Requirement + Send + Sync + 'static> Policy for All<R, DifferentRecipient> {
    type Actor = AccountRoles;
    type Input = laravel::Result<Params<Ulid>>;
    type Target = Ulid;

    async fn authorize(actor: &AccountRoles, input: Self::Input) -> laravel::Result<Ulid> {
        let recipient = match input {
            Ok(Params(recipient)) => recipient,
            Err(error) => {
                actor.authorize(Self::allows_actor, ()).await?;
                return Err(error);
            }
        };
        actor.authorize(Self::allows_recipient, recipient).await?;
        Ok(recipient)
    }
}
