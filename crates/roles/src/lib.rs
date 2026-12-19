//! How the application decides who may do what.
//!
//! Suppose Alice signs in and asks to see the user directory. **Authentication**
//! identifies Alice as the *actor*, the account making the request.
//! **Authorization** decides whether Alice may see other people's names and
//! email addresses. The directory returns `401` for missing or invalid
//! credentials and `403` when the request lacks `users.list`.
//!
//! ## Which account makes the request?
//!
//! On a [protected API route](api_credentials()), an `Authorization` header
//! selects bearer authentication. The token owner is the actor, even if
//! the browser has a cookie for another account. An invalid token fails
//! the request. Without that header, the session guard identifies the
//! actor and writes require CSRF protection.
//!
//! Alice's session can use all her current grants. A token scoped to
//! `users.list` lets her read the directory only while she holds that
//! permission. It cannot invite users even if one of her roles grants
//! `users.invite`. A token with no scopes cannot exercise any permission.
//!
//! ## From a role to a permit
//!
//! 1. A **[permission](Permission)** names an ability such as `users.list`.
//!    Packages declare these keys in the [catalog](PermissionCatalog). A fresh
//!    installation has no roles or assignments. Registering an account gives
//!    it no permissions.
//! 2. A **role** groups permissions. Suppose Alice is assigned a custom role
//!    called *Directory reader* that includes `users.list`. Alice gains that
//!    ability alongside any permissions from her other roles. Renaming the
//!    role preserves her access. Removing her last source of `users.list`
//!    takes effect even if she stays signed in.
//! 3. A **[policy](Policy)** checks a proposed action. For a directory request
//!    it checks `users.list` and approves a page number. A **[permit](Permit)**
//!    binds that page to Alice and the credential verified for this request.
//!    The action reads the page named in the permit and checks that
//!    Alice still has access when it opens the page. [User listing example](../users/struct.ListUsers.html).
//!
//! ## Who may give a role to someone else?
//!
//! To [give Ben a role](GrantRoles), Alice must hold one role that both grants
//! `roles.grant` and explicitly allows assigning the requested role. If her
//! role allows giving out *Directory reader*, that rule alone gives her no
//! authority to assign *Night auditor*. A role may explicitly allow its holders
//! to assign that same role to other people. The action rejects every
//! direct self-grant. Alice can see her choices at `GET /api/roles/grantable`.
//!
//! [Managing role definitions](ManageRoles) requires `roles.manage`. Holders
//! can inspect the definitions at `GET /api/roles` and [revoke an assignment](RevokeRole)
//! at `DELETE /api/users/{user}/roles/{role}`.
//!
//! The host can opt into the trusted `roles:bootstrap` console command for recovery.
//! The action behind that command is private to this crate.
//!
//! ```compile_fail,E0603
//! use roles::actions::BootstrapRoleAction;
//! ```
//!
//! ## Where to put a new check
//!
//! In the crate that owns the operation, declare the required keys once in
//! [`Policy::Requires`]. The issuer and the transaction use that same rule.
//! Use [`Policy::authorize_target`] for decisions about the proposed input,
//! such as rejecting a self-grant. Check facts that can change before the
//! operation finishes in the transaction itself. For example, the users crate
//! checks [who can cancel an invitation](../users/invitations/struct.CancelInvitation.html)
//! while holding the reservation lock.
//!
//! Register [credential middleware](api_credentials()) on each protected API
//! route. Use [`Authorized`] when the route supplies the policy input or
//! [`ActingUser`] when the handler chooses it in code. Both return `403`
//! if the route omits the middleware, even for a signed-in account.
//! The [permit guide](Permit) explains which mistakes Rust catches at the
//! call site and which decisions depend on live database state.
//!
//! ## Adding another entry point
//!
//! A directory export that reads the accounts table directly would skip
//! the permission check. Pass the permit and transaction to
//! [`ListUsersAction`](../users/struct.ListUsersAction.html) so the export
//! reads only the approved page. For role assignments, use [`GrantRoleAction`].
//!
//! Run [`just check-data-access`](../check_data_access/index.html) from the
//! workspace root. CI runs it on pushes and pull requests. It flags files
//! missing from the module tree. Dylint checks database calls, including calls
//! expanded from macros. It also flags [indirect access](../check_data_access/index.html#indirect-access)
//! such as passing a query constructor as a callback or running a query
//! object returned by a repository.
//! The [workspace convention](../check_data_access/index.html#where-queries-belong)
//! is narrower here. Only the PostgreSQL adapter under `src/repository/postgres/`
//! and its children may issue repository queries.
//!
//! In review, follow each entry point to the read or write. Check that the
//! permission covers the intended operation and that the transaction verifies
//! the actor, credential and target. Trace callbacks whose targets are
//! unknown to the lint and check the database account's privileges.

#![cfg_attr(not(test), deny(clippy::missing_errors_doc, clippy::missing_panics_doc))]

mod actions;
mod data;
mod grant_paths;
mod http;
mod invitation_powers;
mod permission_rule;
mod permit;
#[cfg(permit_privacy)]
mod permit_privacy;
mod provider;
mod repository;
#[cfg(test)]
mod testing;

pub use actions::{GrantRoleAction, RevokeRoleAction};
pub use data::{
    EditRole, GrantRecipient, GrantRoles, KeyArray, ManageRoles, PermissionCatalog, RequestedRole, RevokeRole,
    RoleGrantData, RoleKey,
};
pub use http::handlers::RolesApi;
pub use invitation_powers::InvitationApproval;
pub use permission_rule::{Permission, PermissionRule};
pub use permit::{
    ActingUser, And, Authorized, BearerLookup, BearerProvider, Or, PermissionKey, PermissionRequirement, Permit,
    Policy, ReadPermit, TransactionPermit, UserPermissions, WritePermit, api_credentials, browser_session,
};
pub use provider::{RolesServiceProvider, register_tenant_roles};
pub use repository::postgres::assignments::invitations::{
    InvitationGrantPermit, InvitationPermission, InvitationRoles, LockedRolePolicy,
};
