//! Role grants, their authorized recipients, and the resulting assignments.

use laravel::{auth::Authorizable, routing::Params, str::Ulid};

use crate::{AccountRoles, All, IsManager, Policy, Requirement, Role};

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
