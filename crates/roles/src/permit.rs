//! Issuing policy-checked permits for an authenticated account.

use std::{fmt, marker::PhantomData, ops::Deref};

use laravel::{
    auth::{Authenticatable, Authorizable},
    str::Ulid,
};

use crate::{
    Permission,
    repository::{DatabaseRolesRepository, RolesRepository},
    service::Service,
};

/// Selects the Laravel policy method and inputs required by a handler.
pub trait Policy: Sized + Send + Sync + 'static {
    /// Handler input for the policy, such as route parameters or `()`.
    type Input: Send;

    /// The domain value approved by the policy and retained in the permit.
    type Target: Send + Sync + fmt::Debug;

    /// Checks this action for the given actor and target.
    ///
    /// # Errors
    ///
    /// Returns the Laravel policy denial or a failed lookup.
    fn authorize(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send;
}

/// Proof that policy `P` approved an action for the signed-in actor.
///
/// Dereferencing the permit borrows the [approved target](Policy::Target).
/// The permit records a decision at issue time. A service must recheck
/// the actor's authority in the transaction that uses it. For protected
/// writes, it must also lock a supporting grant until the transaction ends.
///
/// A caller cannot issue an operation's permit from permission claims.
///
/// ```compile_fail,E0624
/// # use roles::{Permit, Policy, UserPermissions};
/// # async fn issue<P: Policy>(claims: &UserPermissions, input: P::Input) -> laravel::Result<Permit<P>> {
/// Permit::<P>::issue(claims, input).await
/// # }
/// ```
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
    pub(crate) async fn issue(actor: &UserPermissions, input: P::Input) -> laravel::Result<Self> {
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

/// Effective permissions resolved for one account at the time of an authorization check.
///
/// ```compile_fail,E0451
/// # use laravel::str::Ulid;
/// # use roles::{GrantRoles, UserPermissions};
/// # fn claims(id: Ulid) -> UserPermissions {
/// UserPermissions { id, permissions: vec![GrantRoles::PERMISSION] }
/// # }
/// ```
#[derive(Debug)]
pub struct UserPermissions {
    /// Account whose assignments supplied these permissions.
    pub(crate) id: Ulid,

    /// Permissions decoded from the account's assigned roles.
    pub(crate) permissions: Vec<Permission>,
}

impl UserPermissions {
    /// The account whose permissions were resolved.
    pub fn id(&self) -> Ulid {
        self.id
    }

    /// Whether any assigned role supplied this permission when the snapshot was taken.
    pub fn has(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }
}

impl Authorizable for UserPermissions {}

/// The authenticated user on whose behalf an operation runs.
pub type ActingUser<U> = Actor<U, DatabaseRolesRepository>;

/// Resolves permissions using the same role store as the authenticated route.
#[derive(Debug)]
pub struct Actor<U, R> {
    /// Selects the service that supplies this actor's permissions.
    repository: PhantomData<R>,

    /// The model returned by the authentication guard.
    user: U,
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Actor<U, R> {
    /// Wraps an account obtained from the authentication guard.
    pub(crate) fn new(user: U) -> Self {
        Self {
            user,
            repository: PhantomData,
        }
    }

    /// The authenticated account model.
    pub fn user(&self) -> &U {
        &self.user
    }

    /// Resolves current permissions and issues proof for the action and target.
    ///
    /// # Errors
    ///
    /// Returns lookup, decoding, or policy errors before issuing a permit.
    pub async fn permit<P: Policy>(&self, input: P::Input) -> laravel::Result<Permit<P>> {
        Permit::<P>::issue(&self.permissions().await?, input).await
    }

    /// Loads the account's current permissions from the registered roles service.
    ///
    /// # Errors
    ///
    /// Returns a service resolution, storage or catalog decoding error.
    pub async fn permissions(&self) -> laravel::Result<UserPermissions> {
        let id = self.user.auth_id();
        let service = laravel::resolve::<Service<R>>().await?;

        Ok(UserPermissions {
            id,
            permissions: service.permissions(id).await?,
        })
    }
}
