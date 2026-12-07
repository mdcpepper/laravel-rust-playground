//! Issuing policy-checked permits for an authenticated account.

pub(crate) mod transaction;

use std::{fmt, marker::PhantomData, sync::Arc};

use laravel::{
    auth::{Authenticatable, Authorizable},
    db::{self, AnyTransaction},
    str::Ulid,
};

use crate::{
    Permission, ResolvePermissionsAction, RolePolicy,
    repository::{DatabaseRolesRepository, RolesRepository},
};

/// Defines what an actor must be allowed to do and what the action may use.
///
/// Each action declares its required [`PERMISSION`](Self::PERMISSION). The
/// issuer checks that key against the actor's [effective permissions](UserPermissions)
/// before asking [`authorize_target`](Self::authorize_target) to check the
/// proposed input. On success, the [permit](Permit) retains the target for
/// the action. Include the actor ID and the approved resource or query so
/// the caller supplies them only once.
///
/// # Implement an action in a domain package
///
/// The users package defines its invitation policy this way. Any holder of
/// `users.invite` may propose a new account. The action needs the approved
/// inviter's ID to lock the grant and record who issued the invitation.
///
/// ```rust
/// use laravel::str::Ulid;
/// use roles::{Permission, Policy, UserPermissions};
///
/// struct InviteUsers;
///
/// impl Policy for InviteUsers {
///     const PERMISSION: Permission = Permission::new("users.invite");
///     type Input = ();
///     type Target = Ulid;
///
///     async fn authorize_target(actor: &UserPermissions, (): ()) -> laravel::Result<Ulid> {
///         Ok(actor.id())
///     }
/// }
/// ```
///
/// For a new permission, [register the key](Permission::register) in the
/// owning provider and install it with a package migration. Give the action
/// a `&Permit<YourAction>` parameter. Recheck the approved actor's grant
/// where the action reads or writes the protected data.
///
/// Use the same permission constant at issuance and at the transaction
/// check. Rust checks the type of permit each action asks for. Choosing
/// the right permission key is a domain rule. Test it by asking a directory
/// reader with only `users.list` to issue an invitation. The action should
/// deny the request and leave the pending account count unchanged.
pub trait Policy: Sized + Send + Sync + 'static {
    /// Permission checked before preparing the target and rechecked by protected operations.
    const PERMISSION: Permission;

    /// Handler input for the policy, such as route parameters or `()`.
    type Input: Send;

    /// The domain value approved by the policy and retained in the permit.
    type Target: Send + Sync + fmt::Debug;

    /// Checks action-specific rules and prepares the target after the permission check.
    ///
    /// # Errors
    ///
    /// Returns the Laravel policy denial or a failed lookup.
    fn authorize_target(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send;
}

/// Proof that policy `P` approved an action for the signed-in actor.
///
/// Read `&Permit<GrantRoles>` as “borrow the decision for granting a role.”
/// The name inside `<...>` is part of the Rust type. A caller that presents
/// a permit for listing users gets a compiler error, even when the same
/// person holds both permissions. The `&` lets the action use the decision
/// without taking ownership of it.
///
/// A successful build means callers supplied the required type. Whether a
/// particular request succeeds depends on who signs in and which roles
/// they hold when it runs. Alice can make the same request before and after
/// losing a role and receive different answers from the same running program.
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
/// use roles::{ActingUser, GrantRoles, RoleGrantData, RoleKey, GrantRoleAction};
///
/// async fn assign<U: Authenticatable<Id = Ulid>>(
///     actor: &ActingUser<U>,
///     recipient: Ulid,
///     role: RoleKey,
///     roles: &GrantRoleAction,
/// ) -> laravel::Result<RoleGrantData> {
///     let permit = actor.permit::<GrantRoles>(Ok(Params(recipient))).await?;
///     db::transaction(async |tx| roles.execute(&permit, tx, Ok(role.into())).await).await
/// }
/// ```
///
/// Here `Ok(Params(recipient))` supplies an ID the caller has already parsed.
/// In a handler, [`GrantRecipient`](crate::GrantRecipient) checks the route
/// text for overflow and defers any error until the policy checks permission.
/// In the example, `.await?` waits for authorization and returns the error
/// to the caller if the policy denies the request. Only a successful check
/// reaches `GrantRoleAction::execute`.
///
/// An action can use an owned permit only in its issuing request. The
/// action checks the request context before using the approved target.
/// For deferred work, carry actor and target identifiers and reauthorize
/// the operation when it executes.
///
/// # Recheck permission in the transaction
///
/// The compiler checks that `GrantRoleAction::execute` receives the right kind of permit.
/// Whether the actor **still** holds `roles.grant` depends on database
/// state. A role edit could remove that permission after `permit` succeeds.
/// If the actor loses their last supporting grant before the write checks it,
/// the action returns `403` and creates no assignment.
///
/// In a protected write, [lock the permit’s supporting grant](Self::lock_in)
/// before using its approved target. PostgreSQL holds locks on the account's
/// assignment and its role-to-permission mapping through commit or rollback.
/// A role grant also locks the matching direct rule on that same assigned role.
/// A concurrent revocation of that grant must wait once the locks are held.
/// For a protected read, [recheck the permit’s permission](Self::require_in) in the
/// same transaction. A read already in progress may finish after revocation.
/// For a repository boundary, pass a [`ReadPermit`](crate::ReadPermit) or
/// [`WritePermit`](crate::WritePermit) so the operation receives its checked transaction.
///
/// # Why direct issuance fails
///
/// A `compile_fail` doctest like the one below passes when Rust rejects
/// the example. A well-typed call can still return `403` when it runs
/// the policy or rechecks the grant.
///
/// Permit fields are private to this module. Even a caller that knows both
/// account IDs cannot construct a [grant permit by hand](crate::GrantRoles).
/// The issuer is private to the roles crate. It checks the action's declared
/// permission and target before constructing the value. Implementing a
/// different policy produces a different permit type.
///
/// The caller below holds a [permission snapshot](UserPermissions) and
/// tries to issue a fresh permit from it. Rust rejects access to `issue`.
/// Request a permit from the authenticated actor as in `assign` above.
///
/// ```compile_fail,E0624
/// # use roles::{Permit, Policy};
/// fn obtain_issuer<P: Policy>() {
///     let _issuer = Permit::<P>::issue;
/// }
/// ```
#[derive(Debug)]
pub struct Permit<P: Policy> {
    /// Request that authenticated the actor.
    scope: RequestScope,

    /// Authenticated account whose grant must still support this operation.
    actor_id: Ulid,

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
    pub(crate) async fn issue(scope: &RequestScope, actor: &UserPermissions, input: P::Input) -> laravel::Result<Self> {
        scope.require_current()?;

        let approved = actor.authorize_target::<P>(input).await?;

        scope.require_current()?;

        Ok(Self {
            approved,
            actor_id: actor.id,
            scope: scope.clone(),
            requirement: PhantomData,
        })
    }

    /// Borrows the target approved for the current request.
    ///
    /// Reading the target requires a request check. An unchecked reference cannot be obtained by coercion.
    ///
    /// ```compile_fail,E0308
    /// # use roles::{GrantRoles, Permit};
    /// fn unchecked(permit: &Permit<GrantRoles>) -> &GrantRoles {
    ///     permit
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 outside the context that issued the permit.
    pub fn target(&self) -> laravel::Result<&P::Target> {
        self.scope.require_current()?;

        Ok(&self.approved)
    }

    /// Returns the authenticated account for a repository-specific transactional check.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the issuing request.
    pub(crate) fn actor_id(&self) -> laravel::Result<Ulid> {
        self.scope.require_current()?;

        Ok(self.actor_id)
    }

    /// Requires two policy decisions used together to belong to the same actor and current request.
    ///
    /// # Errors
    ///
    /// Returns 403 if either request has ended or the actors differ.
    pub fn require_same_actor<Q: Policy>(&self, other: &Permit<Q>) -> laravel::Result<()> {
        if self.actor_id()? != other.actor_id()? {
            return Err(laravel::abort(403));
        }

        Ok(())
    }

    /// Rechecks the declared permission before opening a protected read.
    ///
    /// # Errors
    ///
    /// Returns 403 for another request or lost permission. Storage errors propagate.
    pub async fn require_in(&self, tx: &mut AnyTransaction<'_>) -> laravel::Result<&P::Target> {
        P::PERMISSION.require_in(tx, self.actor_id()?).await?;

        self.target()
    }

    /// Locks the grant for this action in the transaction that will use the target.
    ///
    /// # Errors
    ///
    /// Returns 403 for another request or a missing grant. Storage errors propagate.
    pub async fn lock_in(&self, tx: &mut AnyTransaction<'_>) -> laravel::Result<&P::Target> {
        if !P::PERMISSION.lock_in(tx, self.actor_id()?).await? {
            return Err(laravel::abort(403));
        }

        self.target()
    }
}

/// Identifies the request currently dispatching a protected operation.
#[derive(Clone, Debug)]
pub(crate) struct RequestScope(Arc<()>);

tokio::task_local! {
    /// Private scope installed by the roles provider around request handling.
    static CURRENT_REQUEST: RequestScope;
}

impl RequestScope {
    /// Runs a request with fresh authority, restoring the outer scope on return.
    pub(crate) async fn run<T>(request: impl Future<Output = T>) -> T {
        CURRENT_REQUEST.scope(Self(Arc::new(())), request).await
    }

    /// Returns 403 if the operation is running outside the request pipeline.
    ///
    /// # Errors
    ///
    /// Returns 403 when there is no active authorization scope.
    fn current() -> laravel::Result<Self> {
        CURRENT_REQUEST
            .try_with(Clone::clone)
            .map_err(|_outside_request| laravel::abort(403))
    }

    /// Rejects a saved actor or permit presented outside its original request.
    ///
    /// # Errors
    ///
    /// Returns 403 when the active request differs or has ended.
    fn require_current(&self) -> laravel::Result<()> {
        if Arc::ptr_eq(&self.0, &Self::current()?.0) {
            Ok(())
        } else {
            Err(laravel::abort(403))
        }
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
    /// Checks the declared permission before applying the action's target rules.
    ///
    /// # Errors
    ///
    /// Propagates permission denials and target errors.
    pub(crate) async fn authorize_target<P: Policy>(&self, input: P::Input) -> laravel::Result<P::Target> {
        self.authorize(RolePolicy::has_permission, P::PERMISSION).await?;

        P::authorize_target(self, input).await
    }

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
    /// Context in which the guard authenticated this account.
    pub(crate) scope: RequestScope,

    /// Selects the action that supplies this actor's permissions.
    repository: PhantomData<R>,

    /// The model returned by the authentication guard.
    user: U,
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Actor<U, R> {
    /// Wraps an account obtained from the authentication guard.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the request pipeline.
    pub(crate) fn new(user: U) -> laravel::Result<Self> {
        Ok(Self {
            scope: RequestScope::current()?,
            user,
            repository: PhantomData,
        })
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
    pub async fn permit<P: Policy>(&self, input: impl Into<P::Input> + Send) -> laravel::Result<Permit<P>> {
        Permit::<P>::issue(&self.scope, &self.permissions().await?, input.into()).await
    }

    /// Loads the account's current permissions from the registered roles action.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the actor’s request or an action resolution, storage or catalog decoding error.
    pub async fn permissions(&self) -> laravel::Result<UserPermissions> {
        self.scope.require_current()?;

        let id = self.user.auth_id();
        let action = laravel::resolve::<ResolvePermissionsAction<R>>().await?;

        let permissions = db::transaction(async |tx| action.execute(tx, id).await).await?;

        self.scope.require_current()?;

        Ok(UserPermissions { id, permissions })
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, testing::prelude::*};

    use crate::{
        InvitationRoles, ManageRoles,
        testing::{allow_role_grants, management_account, roles_app},
    };

    use super::{ActingUser, RequestScope};

    /// Sharing a request does not let one actor contribute a second actor's grant authority.
    #[laravel::test(app = roles_app)]
    async fn combined_permits_require_one_actor(_app: Application) -> laravel::Result<()> {
        RequestScope::run(async {
            let first = ActingUser::new(management_account().await?)?;
            let second = ActingUser::new(crate::testing::TestAccount::persist().await?)?;

            allow_role_grants("coordinators").await?;

            db::table("user_roles")
                .insert(db::values! {
                    user_id: second.user().id, role: "coordinators"
                })
                .await?;

            let manage = first.permit::<ManageRoles>(()).await?;
            let grants = second.permit::<InvitationRoles>(Vec::new()).await?;

            let denied = manage.require_same_actor(&grants);

            assert_eq!(denied.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

            Ok(())
        })
        .await
    }
}
