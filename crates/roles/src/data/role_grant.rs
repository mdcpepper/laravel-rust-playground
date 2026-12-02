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

/// The manager and recipient approved for a role grant.
///
/// Both account IDs are read-only once the permit is issued.
///
/// ```compile_fail,E0594
/// # use roles::{GrantRoles, Permit};
/// # fn redirect(mut permit: Permit<GrantRoles>) {
/// permit.recipient_id = permit.manager_id;
/// # }
/// ```
#[derive(Debug)]
pub struct GrantRoles {
    /// The authenticated manager granting the role.
    pub manager_id: Ulid,

    /// The other account receiving the role.
    pub recipient_id: Ulid,
}

/// The requirements shared by the named role policies and grant issuance.
pub(super) type RoleGrantGuard = All<IsManager, DifferentRecipient>;

impl Policy for GrantRoles {
    type Actor = AccountRoles;
    type Input = <RoleGrantGuard as Policy>::Input;
    type Target = Self;

    async fn authorize(actor: &AccountRoles, input: Self::Input) -> laravel::Result<Self> {
        let recipient_id = RoleGrantGuard::authorize(actor, input).await?;
        Ok(Self {
            manager_id: actor.id,
            recipient_id,
        })
    }
}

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
