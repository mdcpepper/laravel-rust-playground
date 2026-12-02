//! Composable requirements and permits derived from account roles.

use std::marker::PhantomData;

use laravel::{
    auth::{Authenticatable, Authorizable},
    routing::Params,
    str::Ulid,
};

use super::{Permission, Role};

/// A condition evaluated against the roles of one authenticated account.
///
/// Custom requirements can be combined with the built-in checks.
///
/// ```
/// use roles::{All, IsStaff, Requirement, Role};
///
/// struct HasOneRole;
///
/// impl Requirement for HasOneRole {
///     fn is_satisfied_by(roles: &[Role]) -> bool {
///         roles.len() == 1
///     }
/// }
///
/// type StaffOnly = All<IsStaff, HasOneRole>;
/// assert!(StaffOnly::is_satisfied_by(&[Role::Staff]));
/// assert!(!StaffOnly::is_satisfied_by(&[Role::Manager]));
/// assert!(!StaffOnly::is_satisfied_by(&[Role::Staff, Role::Manager]));
/// ```
pub trait Requirement {
    /// Returns whether these roles satisfy the condition.
    fn is_satisfied_by(roles: &[Role]) -> bool;
}

/// Requires a role that grants the directory listing permission.
#[derive(Debug)]
pub enum CanListUsers {}

impl Requirement for CanListUsers {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.iter().any(|role| role.grants(Permission::ListUsers))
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

/// Requires the recipient to be an account other than the actor.
#[derive(Debug)]
pub enum DifferentRecipient {}

impl DifferentRecipient {
    /// Compares the recipient with the authenticated account.
    fn is_satisfied_by(actor: &AccountRoles, recipient: Ulid) -> bool {
        actor.id != recipient
    }
}

/// Requires both conditions for the same actor, optionally with a recipient.
#[derive(Debug)]
pub struct All<A, B>(PhantomData<(A, B)>);

impl<A: Requirement, B: Requirement> Requirement for All<A, B> {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        A::is_satisfied_by(roles) && B::is_satisfied_by(roles)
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

/// Role assignments loaded for one authenticated account on this request.
#[derive(Debug)]
pub struct AccountRoles {
    /// Account whose assignments were read.
    pub id: Ulid,
    /// Roles returned by the role store.
    pub roles: Vec<Role>,
}

impl Authorizable for AccountRoles {}

/// The authenticated model and its request-scoped role assignments.
#[derive(Debug)]
pub struct RequestUser<U> {
    /// The model returned by the authentication guard.
    user: U,
    /// The role snapshot associated with this model.
    membership: AccountRoles,
}

impl<U> RequestUser<U> {
    /// The full authenticated model.
    pub fn user(&self) -> &U {
        &self.user
    }

    /// The roles loaded for this account.
    pub fn roles(&self) -> &[Role] {
        &self.membership.roles
    }

    /// Issues proof for the action and target approved by its Laravel policy.
    ///
    /// # Errors
    ///
    /// Propagates policy errors, including the denial's status and message.
    pub async fn permit<P: Policy>(&self, input: P::Input) -> laravel::Result<Permit<P>>
    where
        Self: AsRef<P::Actor>,
    {
        let target = P::authorize(self.as_ref(), input).await?;
        Ok(Permit {
            actor_id: self.membership.id,
            target,
            requirement: PhantomData,
        })
    }
}

impl<U: Sync> Authorizable for RequestUser<U> {}

impl<U> AsRef<RequestUser<U>> for RequestUser<U> {
    fn as_ref(&self) -> &Self {
        self
    }
}

impl<U> AsRef<AccountRoles> for RequestUser<U> {
    fn as_ref(&self) -> &AccountRoles {
        &self.membership
    }
}

/// Pairs an authenticated model with the roles read for it.
pub fn request_user<U: Authenticatable<Id = Ulid>>(user: U, roles: Vec<Role>) -> RequestUser<U> {
    RequestUser {
        membership: AccountRoles {
            id: user.auth_id(),
            roles,
        },
        user,
    }
}

/// Selects the Laravel policy method and inputs required by a handler.
pub trait Policy: Sized + Send + Sync + 'static {
    /// The full request user or the account's model-independent role assignments.
    type Actor: Sync;
    /// Handler input for the policy, such as route parameters or `()`.
    type Input: Send;
    /// The domain value approved by the policy and retained in the permit.
    type Target: Send + Sync + std::fmt::Debug;

    /// Checks this action for the given actor and target.
    ///
    /// # Errors
    ///
    /// Returns the Laravel policy denial or a failed lookup.
    fn authorize(actor: &Self::Actor, input: Self::Input)
    -> impl Future<Output = laravel::Result<Self::Target>> + Send;
}

impl<R: Requirement + Send + Sync + 'static> Policy for R {
    type Actor = AccountRoles;
    type Input = ();
    type Target = ();

    async fn authorize(actor: &AccountRoles, (): ()) -> laravel::Result<()> {
        actor
            .authorize(|account: &AccountRoles| R::is_satisfied_by(&account.roles), ())
            .await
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

/// Proof that the signed-in actor was authorized for this action.
#[derive(Debug)]
pub struct Permit<P: Policy> {
    /// The authenticated account for which the policy was checked.
    pub(crate) actor_id: Ulid,
    /// The input for which the policy granted access.
    target: P::Target,
    /// Prevents conversion to proof of another action through lifetime subtyping.
    requirement: PhantomData<fn(P) -> P>,
}

impl<P: Policy> Permit<P> {
    /// The exact target approved for this action.
    pub fn target(&self) -> &P::Target {
        &self.target
    }
}
