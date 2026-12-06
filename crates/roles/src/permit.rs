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

/// Defines what an actor must be allowed to do and what the service may use.
///
/// `Input` is the proposed operation. `authorize` checks a Laravel policy
/// against the actor's [effective permissions](UserPermissions). On success
/// it returns a `Target`, which [`Permit<Self>`](Permit) retains for the
/// service. Put the actor ID and any approved resource or query in the
/// target so callers only supply those values once.
///
/// | Action | Input to authorize | What the permit retains |
/// | --- | --- | --- |
/// | [`ManageRoles`](crate::ManageRoles) | `()` | The manager's account ID |
/// | [`EditRole`](crate::EditRole) | Role key from the route | The manager's ID and the validated key |
/// | [`GrantRoles`](crate::GrantRoles) | Recipient ULID from the route | The actor's ID and the other account's ID |
/// | [`RevokeRole`](crate::RevokeRole) | Recipient ULID and stable role key from the route | The manager's ID, recipient ID and role key |
///
/// # Implement an action in a domain package
///
/// The users package defines its invitation policy this way. Any holder of
/// `users.invite` may propose a new account. The service needs the approved
/// inviter's ID to lock the grant and record who issued the invitation.
///
/// ```rust
/// use laravel::{auth::Authorizable, str::Ulid};
/// use roles::{Permission, Policy, RolePolicy, UserPermissions};
///
/// struct InviteUsers;
///
/// impl InviteUsers {
///     const PERMISSION: Permission = Permission::new("users.invite");
/// }
///
/// impl Policy for InviteUsers {
///     type Input = ();
///     type Target = Ulid;
///
///     async fn authorize(actor: &UserPermissions, (): ()) -> laravel::Result<Ulid> {
///         actor.authorize(RolePolicy::has_permission, Self::PERMISSION).await?;
///         Ok(actor.id())
///     }
/// }
/// ```
///
/// For a new permission, [register the key](Permission::register) in the
/// owning provider and install it with a package migration. Give the service
/// a `&Permit<YourAction>` parameter. Recheck the approved actor's grant
/// where the service reads or writes the protected data.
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
/// # Use a permit for a specific recipient
///
/// A handler can take [`Authorized<U, P>`](crate::Authorized) when the route
/// or query supplies the policy input. Its `permit()` method borrows the
/// decision already made for that request. When the caller selects the
/// input in code, take an [`ActingUser`] from the request and call its
/// `permit::<P>(input)` method. This resolves the actor's current permissions
/// and can return a policy denial.
///
/// For example, a caller with a signed-in actor and a recipient ULID can
/// assign a role as follows. The policy binds the two account IDs to the
/// permit. The chosen role is an input to the write.
///
/// ```no_run
/// use laravel::{auth::Authenticatable, db, routing::Params, str::Ulid};
/// use roles::{ActingUser, GrantRoles, RoleGrantData, RoleKey, RolesService};
///
/// async fn assign<U: Authenticatable<Id = Ulid>>(
///     actor: &ActingUser<U>,
///     recipient: Ulid,
///     role: RoleKey,
///     roles: &RolesService,
/// ) -> laravel::Result<RoleGrantData> {
///     let permit = actor.permit::<GrantRoles>(Ok(Params(recipient))).await?;
///     db::transaction(async |tx| roles.grant_role(&permit, tx, role).await).await
/// }
/// ```
///
/// [`GrantRoles`](crate::GrantRoles) takes a route extraction result as its
/// input. Here `Ok(Params(recipient))` supplies an ID the caller has already
/// parsed. A handler can pass the route result through so the policy can
/// deny an unauthorized actor before reporting an invalid recipient.
///
/// # Recheck permission in the transaction
///
/// The compiler checks that `grant_role` receives the right kind of permit.
/// Whether the actor **still** holds `roles.grant` depends on database
/// state. For example, a manager could remove that permission after
/// `permit` succeeds. If the actor loses their last supporting grant before
/// the write checks it, the service returns `403` and creates no assignment.
///
/// In a protected write, [lock a supporting grant](Permission::lock_in)
/// and proceed only on `true`. PostgreSQL holds locks on the account's
/// assignment and its role-to-permission mapping through commit or rollback.
/// A role grant also locks the matching direct rule on that same assigned role.
/// A concurrent revocation of that grant must wait once the locks are held.
/// For a protected read, [recheck permission](Permission::require_in) in the
/// same transaction. A read already in progress may finish after revocation.
///
/// # Why direct issuance fails
///
/// A `compile_fail` doctest like the one below passes when Rust rejects
/// the example. A well-typed call can still return `403` when it runs
/// the policy or rechecks the grant.
///
/// A caller holding a [permission snapshot](UserPermissions) might try to
/// issue a permit after the actor's assignments changed. Rust rejects the
/// call below because the `issue` constructor is crate-private. Request a
/// permit from the authenticated actor as in `assign` above.
///
/// ```compile_fail,E0624
/// # use roles::{Permit, Policy, UserPermissions};
/// async fn issue<P: Policy>(
///     claims: &UserPermissions,
///     input: P::Input,
/// ) -> laravel::Result<Permit<P>> {
///     Permit::<P>::issue(claims, input).await
/// }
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
/// [`ActingUser`]'s `permissions().await?` returns a snapshot. A policy
/// can use [`has`](Self::has) to check a key and [`id`](Self::id) to check
/// who is acting. The role store supplies both values. This struct literal
/// fails because the fields are private to the crate. Choosing an account
/// ID and listing a desired permission would skip the assignment lookup.
///
/// ```compile_fail,E0451
/// # use laravel::str::Ulid;
/// # use roles::{GrantRoles, UserPermissions};
/// fn claims(id: Ulid) -> UserPermissions {
///     UserPermissions { id, permissions: vec![GrantRoles::PERMISSION] }
/// }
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
