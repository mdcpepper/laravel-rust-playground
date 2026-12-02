//! Issuing policy-checked permits for an authenticated account.

use std::{marker::PhantomData, ops::Deref};

use laravel::{
    auth::{Authenticatable, Authorizable},
    str::Ulid,
};

use crate::Role;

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

/// Proof that the signed-in actor was authorized for this action.
#[derive(Debug)]
pub struct Permit<P: Policy> {
    /// The data returned by the successful policy check.
    approved: P::Target,

    /// Prevents conversion to proof of another action through lifetime subtyping.
    requirement: PhantomData<fn(P) -> P>,
}

impl<P: Policy> Permit<P> {
    /// Issues a permit for the actor and target approved by the named policy.
    ///
    /// # Errors
    ///
    /// Propagates the policy's denial or input error.
    pub(crate) async fn issue(actor: &P::Actor, input: P::Input) -> laravel::Result<Self> {
        Ok(Self {
            approved: P::authorize(actor, input).await?,
            requirement: PhantomData,
        })
    }
}

impl<P: Policy> Deref for Permit<P> {
    type Target = P::Target;

    fn deref(&self) -> &Self::Target {
        &self.approved
    }
}

/// Policy data for a permit that authorizes a specific query.
#[derive(Debug)]
pub struct WithQuery<Q> {
    /// The query approved by the policy.
    pub query: Q,
}

/// Role assignments loaded for one authenticated account.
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
        Permit::<P>::issue(self.as_ref(), input).await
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
