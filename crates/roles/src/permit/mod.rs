//! Issuing policy-checked permits for an authenticated account.
//!
//! The [roles provider](crate::RolesServiceProvider) starts each request
//! [without authority](register_request_scope). Only [credential middleware](api_credentials())
//! can bind a verified account and credential to a fresh [request](RequestScope).
//! The [typed account](VerifiedAccount) stays in the request extensions.
//! The [principal](Principal) holds its ID, credential kind and permission
//! cache. Actors and permits share that principal without storing the
//! bearer secret or password in the request scope.
//!
//! Both [handler extraction](Authorized) and [explicit authorization](Actor::permit)
//! go through [the same issuer](Permit::issue). It checks the request before
//! and after the policy runs. Keep code that can create a snapshot, install
//! authority or issue a permit in this module tree. Domain policies, handlers,
//! actions and repositories are consumers, even inside the roles crate.

mod api_credentials;
mod authorized;
mod requirement;
mod resolve_permissions;
#[cfg(test)]
pub(crate) mod testing;
mod transaction;

pub(crate) use api_credentials::register_request_scope;
pub use api_credentials::{BearerLookup, BearerProvider, api_credentials, browser_session};
pub use authorized::Authorized;
pub(crate) use authorized::AuthorizedUser;
pub use requirement::{And, Or, PermissionKey, PermissionRequirement};
pub(crate) use resolve_permissions::ResolvePermissionsAction;
pub use transaction::{ReadPermit, TransactionPermit, WritePermit};

use std::{fmt, marker::PhantomData, sync::Arc};

use laravel::{
    auth::{Authenticatable, Authorizable},
    axum::http::Extensions,
    db::{self, Transaction},
    str::Ulid,
};
use tokio::sync::OnceCell;

use kernel::database::postgres_transaction;

use crate::{
    Permission, PermissionRule,
    data::RolePolicy,
    permission_rule,
    repository::{DatabaseRolesRepository, RolesRepository},
};

/// Defines what an actor must be allowed to do and what the action may use.
///
/// Declare the required permission keys once in [`Requires`](Self::Requires).
/// The issuer checks that expression against the actor's [effective permissions](UserPermissions).
/// The protected operation checks the same expression against current grants
/// in its transaction. Both checks respect the credential's scopes.
///
/// Once the requirement passes, [`authorize_target`](Self::authorize_target)
/// prepares the approved resource or query. For example, listing users
/// clamps the requested page to `1..=u32::MAX`. [Granting a role](crate::GrantRoles)
/// checks that the recipient differs from the actor. The [permit](Permit)
/// binds the approved target to the verified request.
///
/// # Implement an action in a domain package
///
/// The users package defines its invitation policy this way. Any holder of
/// `users.invite` may propose a new account. The action needs the approved
/// inviter's ID to lock the grant and record who issued the invitation.
///
/// ```rust
/// use laravel::str::Ulid;
/// use roles::{InvitationPermission, Permission, PermissionKey, Policy, UserPermissions};
///
/// struct InviteUsers;
///
/// impl PermissionKey for InviteUsers {
///     const PERMISSION: Permission = InvitationPermission::PERMISSION;
/// }
///
/// impl Policy for InviteUsers {
///     type Requires = Self;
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
/// Choosing the required keys is a domain rule. Test it by asking a directory
/// reader with only `users.list` to issue an invitation. The action should
/// deny the request and leave the pending account count unchanged.
///
/// # Combine permissions for an action
///
/// Use [`And`] and [`Or`] to combine keys at any depth. The following
/// policy requires `reports.view` plus either `roles.manage` or `roles.grant`. The action takes
/// `&Permit<ViewRoleReport>`. The operands contribute only their permission keys. The report
/// policy approves its own target.
///
/// ```
/// use roles::{And, GrantRoles, ManageRoles, Or, Permission, PermissionKey, Policy, UserPermissions};
/// use laravel::str::Ulid;
///
/// struct ViewRoleReport;
/// impl PermissionKey for ViewRoleReport {
///     const PERMISSION: Permission = Permission::new("reports.view");
/// }
///
/// impl Policy for ViewRoleReport {
///     type Requires = And<Self, Or<ManageRoles, GrantRoles>>;
///     type Input = ();
///     type Target = Ulid;
///
///     async fn authorize_target(actor: &UserPermissions, (): ()) -> laravel::Result<Ulid> {
///         Ok(actor.id())
///     }
/// }
/// ```
///
/// Transactional reads evaluate the full expression against current grants.
/// Writes lock the grants for a satisfying branch until the transaction ends.
/// Every branch must also fit the original credential. For example, a token
/// scoped to `reports.view` and `roles.manage` cannot switch to `roles.grant`
/// if the account loses `roles.manage` after issuance.
///
/// Two policies with the same requirement still approve different operations.
///
/// ```compile_fail,E0308
/// # use roles::{Permit, Policy};
/// fn reuse<A: Policy, B: Policy<Requires = A::Requires>>(permit: &Permit<A>) -> &Permit<B> {
///     permit
/// }
/// ```
pub trait Policy: Sized + Send + Sync + 'static {
    /// Permission expression checked before preparing the target and again in the protected transaction.
    type Requires: PermissionRequirement;

    /// Handler input for the policy, such as route parameters or `()`.
    type Input: Send;

    /// The domain value approved by the policy and retained in the permit.
    type Target: Send + Sync + fmt::Debug;

    /// Checks rules specific to the proposed target after the issuer checks [`Self::Requires`].
    ///
    /// Calling this method directly only prepares a target. Request a [permit](Permit)
    /// from the [acting user](ActingUser) to authorize the operation.
    ///
    /// # Errors
    ///
    /// Returns an input error, a target-specific denial or a failed lookup.
    fn authorize_target(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send;
}

/// Proof that policy `P` approved a target for the actor and credential verified in this request.
///
/// Read `&Permit<GrantRoles>` as “borrow the decision for granting a role.”
/// The name inside `<...>` is part of the Rust type. A caller that presents
/// a permit for listing users gets a compiler error, even when the same
/// person holds both permissions. The `&` lets the action use the decision
/// without taking ownership of it.
///
/// The [route middleware](crate::api_credentials()) verifies the session
/// or bearer token once. A session can exercise the account's current
/// grants. A bearer token can exercise only current grants covered by
/// its scopes. The permit retains that limit for transaction checks.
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
/// In an HTTP handler, [`GrantRecipient`](crate::GrantRecipient) carries the
/// route text until the issuer checks `roles.grant`. Without permission the
/// caller receives `403` even for a malformed ID. With permission, an invalid
/// or overflowing ULID returns `404` and a self-grant returns `403`.
/// Only an approved recipient reaches [`GrantRoleAction::execute`](crate::GrantRoleAction::execute).
///
/// An action can use an owned permit only in its issuing request.
/// [Target access](Self::target) and transaction checks return `403` after
/// the request ends, even on the next request with the same cookie or token.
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
/// A concurrent revocation of that grant must wait once the locks are held.
///
/// The [role grant action](crate::GrantRoleAction) needs a more specific lock.
/// It rechecks the permit and locks one assigned role that supplies both
/// `roles.grant` and a direct rule for the requested role. Two assignments
/// supplying one condition each cannot authorize the write.
///
/// For a protected read, [recheck the permit’s permission](Self::require_in) in the
/// same transaction. A read already in progress may finish after revocation.
/// For a repository boundary, pass a [`ReadPermit`] or [`WritePermit`] so the
/// operation receives its checked transaction.
///
/// # Why direct issuance fails
///
/// A `compile_fail` doctest like the one below passes when Rust rejects
/// the example. A well-typed call can still return `403` when it runs
/// the policy or rechecks the grant.
///
/// [`ActingUser`] and [`Authorized`] require the account verified by
/// [`api_credentials`](crate::api_credentials()). A framework account alone
/// cannot establish authority. Only the `permit` module tree can bind a
/// credential to a request, construct an actor and its [permission snapshot](UserPermissions),
/// or issue a permit.
///
/// These restrictions apply inside the roles crate too. A handler cannot
/// call the actor constructor on a loaded account. A repository cannot move
/// a permit into another request by replacing its scope. The provider
/// registers middleware without supplying an account or a list of permissions.
///
/// A domain crate can implement [`Policy`] and return its own target.
/// Anyone can construct a [grant target](crate::GrantRoles) from two account
/// IDs. To use it for a grant, the action needs proof that the actor has
/// `roles.grant` and the recipient is someone else. The issuer checks both
/// conditions before returning a `Permit<GrantRoles>`.
/// Even with a snapshot in hand, a caller cannot access `issue`.
/// Request a permit from the authenticated actor as in `assign` above.
///
/// ```compile_fail,E0624
/// # use roles::{Permit, Policy};
/// fn obtain_issuer<P: Policy>() {
///     let _issuer = Permit::<P>::issue;
/// }
/// ```
///
/// Run `just check-permit-privacy` from the workspace root to check access
/// from another module in this crate. The check uses Python 3 to compile
/// a handler using both extractors, then each forbidden operation separately.
/// Each must fail with a privacy diagnostic on the expected item. The
/// compile-fail examples check the corresponding downstream API.
#[derive(Debug)]
pub struct Permit<P: Policy> {
    /// Request that authenticated the actor.
    scope: RequestScope,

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
    /// Returns 403 outside the issuing request or when the actor lacks
    /// the required permissions. Propagates errors from the target policy.
    async fn issue(scope: &RequestScope, actor: &UserPermissions, input: P::Input) -> laravel::Result<Self> {
        scope.require_current()?;

        let approved = actor.authorize_target::<P>(input).await?;

        scope.require_current()?;

        Ok(Self {
            approved,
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

        Ok(self.scope.0.id)
    }

    /// Borrows the issuing credential's limit for a transaction-specific check.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the issuing request.
    pub(crate) fn scopes(&self) -> laravel::Result<Option<&[Permission]>> {
        self.scope.require_current()?;

        Ok(self.scope.scopes())
    }

    /// Checks whether the credential allows an additional permission required by the stored target.
    ///
    /// For example, resending an invitation that includes roles also needs
    /// `roles.grant`. Sessions have no scope restriction. For either credential
    /// the caller must also check the account's grant in its transaction.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the issuing request or when its token omits this permission.
    pub fn require_scope(&self, permission: Permission) -> laravel::Result<()> {
        if !permission_rule::in_scope(self.scopes()?, permission) {
            return Err(laravel::abort(403));
        }

        Ok(())
    }

    /// Rechecks the permission requirement against current grants and the original credential before a read.
    ///
    /// # Errors
    ///
    /// Returns 403 for another request or lost permission. Storage errors propagate.
    pub async fn require_in(&self, tx: &mut Transaction<'_>) -> laravel::Result<&P::Target> {
        P::Requires::RULE
            .require_in(tx, self.actor_id()?, self.scope.scopes())
            .await?;

        self.target()
    }

    /// Locks current grants satisfying this action's requirement within the original credential's scopes.
    ///
    /// On success PostgreSQL holds a shared row lock on an assignment of
    /// the authenticated actor and its matching permission mapping for
    /// each distinct key of one complete branch. Different roles may supply
    /// different keys. A concurrent revocation must wait for commit or
    /// rollback, including rollback to a savepoint preceding the locks.
    ///
    /// If a grant moves while the statement waits, a new snapshot can
    /// suggest another branch. That branch must itself be locked in full
    /// before the caller can use the approved target.
    ///
    /// # Errors
    ///
    /// Returns 403 for another request or a missing grant. Storage errors propagate.
    pub async fn lock_in(&self, tx: &mut Transaction<'_>) -> laravel::Result<&P::Target> {
        let actor = self.actor_id()?;

        P::Requires::RULE
            .require_locked(postgres_transaction(tx)?, actor, self.scope.scopes())
            .await?;

        self.target()
    }
}

/// Credential selected by the route. An empty bearer scope list grants nothing.
#[derive(Debug)]
enum Credential {
    /// A browser session can exercise any current account grant.
    Session,

    /// The token limits the account's grants throughout this request.
    Bearer(Vec<Permission>),
}

/// The authority shared by extractors and permits for one verified request.
#[derive(Debug)]
struct Principal {
    /// Account ID captured when the guard verified the credential.
    id: Ulid,

    /// Limits applied at issuance and in every transaction.
    credential: Credential,

    /// Only handler extractors share this lookup. Explicit checks reload grants.
    snapshot: OnceCell<UserPermissions>,
}

/// The guard identity stays in the request, separate from the permit's scope.
#[derive(Clone)]
struct VerifiedAccount<U> {
    /// Identity returned by the selected guard.
    user: Arc<U>,

    /// Binds this identity to the principal active in the handler.
    scope: RequestScope,
}

/// A fresh allocation distinguishes requests even for identical credentials.
#[derive(Clone, Debug)]
pub(crate) struct RequestScope(Arc<Principal>);

tokio::task_local! {
    /// A nested request starts without access to the outer request's principal.
    static CURRENT_REQUEST: Option<RequestScope>;
}

impl RequestScope {
    /// Binds the verified identity and its credential to one request.
    fn verified<U: Authenticatable<Id = Ulid>>(extensions: &mut Extensions, user: U, credential: Credential) -> Self {
        let scope = Self(Arc::new(Principal {
            id: user.auth_id(),
            credential,
            snapshot: OnceCell::new(),
        }));

        extensions.insert(VerifiedAccount {
            user: Arc::new(user),
            scope: scope.clone(),
        });

        scope
    }

    /// Makes the verified principal current only while dispatching its request.
    async fn run<T>(self, request: impl Future<Output = T>) -> T {
        CURRENT_REQUEST.scope(Some(self), request).await
    }

    /// Returns the token's scope limit, or `None` for a verified session.
    /// The account still needs a grant for every required permission.
    fn scopes(&self) -> Option<&[Permission]> {
        match &self.0.credential {
            Credential::Session => None,
            Credential::Bearer(scopes) => Some(scopes),
        }
    }

    /// Returns 403 if the operation is running outside the request pipeline.
    ///
    /// # Errors
    ///
    /// Returns 403 when there is no active authorization scope.
    fn current() -> laravel::Result<Self> {
        CURRENT_REQUEST
            .try_with(Clone::clone)
            .ok()
            .flatten()
            .ok_or_else(|| laravel::abort(403))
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
/// [`ActingUser`]'s `permissions().await?` returns a snapshot. Use [`has`](Self::has)
/// to inspect one key and [`id`](Self::id) to identify the verified account.
/// On bearer requests the snapshot contains only grants covered by the token.
/// Declare an operation's required keys in [`Policy::Requires`] so the issuer
/// and the transaction check the same rule.
///
/// This struct literal fails because the fields are private to the issuer.
/// Choosing an account ID and listing a desired permission would skip the
/// assignment lookup.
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
    id: Ulid,

    /// Assigned permissions available to this request's credential.
    permissions: Vec<Permission>,
}

impl UserPermissions {
    /// Checks the declared permission before applying the action's target rules.
    ///
    /// # Errors
    ///
    /// Propagates permission denials and target errors.
    async fn authorize_target<P: Policy>(&self, input: P::Input) -> laravel::Result<P::Target> {
        self.authorize(RolePolicy::meets_requirement, P::Requires::RULE).await?;

        P::authorize_target(self, input).await
    }

    /// Whether the effective permissions satisfy the policy's full expression.
    pub(crate) fn has_required_permissions(&self, rule: PermissionRule) -> bool {
        rule.supporting_keys(Some(&self.permissions)).is_some()
    }

    /// The account whose permissions were resolved.
    pub fn id(&self) -> Ulid {
        self.id
    }

    /// Whether the credential allowed this permission and an assigned role supplied it.
    pub fn has(&self, permission: Permission) -> bool {
        self.permissions.contains(&permission)
    }
}

impl Authorizable for UserPermissions {}

/// The authenticated user on whose behalf an operation runs.
///
/// Take this extractor when the handler chooses the policy input in code.
/// Use [`Authorized`] when the request supplies the input. Both use the
/// account verified by [`api_credentials`](crate::api_credentials()). Both
/// return `403` if the middleware is missing or the account type differs.
/// Replacing Laravel's public user cannot change the verified actor.
///
/// A stored role assignment tells you what the account holds. The request
/// can use only the grants allowed by its credential. For example, a token
/// scoped to `users.list` cannot inspect roles even when its owner holds
/// `roles.manage`. Use `actor.permissions().await?` for a snapshot of the
/// effective permissions. For a protected read, request a permit and
/// recheck it in the transaction that reads the data.
///
/// ```no_run
/// use laravel::{auth::Authenticatable, db::Transaction, str::Ulid};
/// use roles::{ActingUser, ManageRoles, ReadPermit};
///
/// async fn checked_manager<U: Authenticatable<Id = Ulid>>(
///     actor: &ActingUser<U>,
///     tx: &mut Transaction<'_>,
/// ) -> laravel::Result<Ulid> {
///     let permit = actor.permit::<ManageRoles>(()).await?;
///     let read = ReadPermit::check(&permit, tx).await?;
///     let (_, manager) = read.into_parts()?;
///
///     Ok(manager.actor_id)
/// }
/// ```
///
/// The lookup that reads all of an account's grants stays internal.
///
/// ```compile_fail,E0432
/// use roles::ResolvePermissionsAction;
/// ```
///
/// The actor constructor is private, even to handlers in the roles crate.
///
/// ```compile_fail,E0624
/// # use laravel::{auth::Authenticatable, str::Ulid};
/// # use roles::ActingUser;
/// fn obtain_constructor<U: Authenticatable<Id = Ulid>>() {
///     let _constructor = ActingUser::<U>::new;
/// }
/// ```
pub type ActingUser<U> = Actor<U, DatabaseRolesRepository>;

/// Resolves permissions using the same role store as the authenticated route.
pub struct Actor<U, R> {
    /// Context in which the guard authenticated this account.
    scope: RequestScope,

    /// Selects the action that supplies this actor's permissions.
    repository: PhantomData<R>,

    /// The identity returned by the authentication guard.
    user: Arc<U>,
}

impl<U, R> fmt::Debug for Actor<U, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Actor")
            .field("id", &self.scope.0.id)
            .finish_non_exhaustive()
    }
}

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Actor<U, R> {
    /// Wraps an account obtained from the authentication guard.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the request that verified this account.
    fn new(account: &VerifiedAccount<U>) -> laravel::Result<Self> {
        account.scope.require_current()?;

        Ok(Self {
            scope: account.scope.clone(),
            user: Arc::clone(&account.user),
            repository: PhantomData,
        })
    }

    /// Borrows the identity selected by the route's credential check.
    /// Access to the identity alone grants no permission.
    pub fn user(&self) -> &U {
        &self.user
    }

    /// Identifies the signed-in account for a browser-only operation without requiring a role.
    ///
    /// # Errors
    ///
    /// Returns 403 for a bearer credential or outside the request that verified the session.
    pub fn session_account_id(&self) -> laravel::Result<kernel::UserId> {
        self.scope.require_current()?;

        if self.scope.scopes().is_some() {
            return Err(laravel::abort(403));
        }

        Ok(self.scope.0.id.into())
    }

    /// Loads fresh grants, applies the original credential's scope limit and
    /// issues a permit for the action and target.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the actor's request or for insufficient permission.
    /// Lookup, decoding and target policy errors propagate.
    pub async fn permit<P: Policy>(&self, input: impl Into<P::Input> + Send) -> laravel::Result<Permit<P>> {
        Permit::<P>::issue(&self.scope, &self.permissions().await?, input.into()).await
    }

    /// Shares one permission lookup among policy extractors for this principal.
    ///
    /// # Errors
    ///
    /// Propagates request denials and permission lookup failures.
    async fn snapshot(&self) -> laravel::Result<&UserPermissions> {
        self.scope.require_current()?;

        self.scope.0.snapshot.get_or_try_init(|| self.permissions()).await
    }

    /// Loads the account's current grants and applies the request's bearer
    /// scopes, if any. Each call performs a fresh lookup, even if a handler
    /// extractor has already cached a snapshot.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the actor’s request or an action resolution, storage or catalog decoding error.
    pub async fn permissions(&self) -> laravel::Result<UserPermissions> {
        self.scope.require_current()?;

        let id = self.scope.0.id;
        let action = laravel::resolve::<ResolvePermissionsAction<R>>().await?;

        let mut permissions = db::transaction(async |tx| action.execute(tx, id).await).await?;

        permission_rule::restrict_to_scopes(&mut permissions, self.scope.scopes());

        self.scope.require_current()?;

        Ok(UserPermissions { id, permissions })
    }
}
