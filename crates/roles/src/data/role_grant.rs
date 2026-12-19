//! Role grants, their authorized recipients, and the resulting assignments.

use std::convert::Infallible;

use laravel::{
    auth::Authorizable,
    axum::{extract::FromRequestParts, http::request::Parts},
    routing::Params,
    str::Ulid,
    validation::InvalidInput,
};

use kernel::parse_ulid;

use crate::{Permission, PermissionKey, Policy, RoleKey, UserPermissions};

use super::RolePolicy;

/// A role key that can be authorized even if other submitted fields are invalid.
#[derive(Debug)]
pub struct RequestedRole {
    /// Role whose direct grant rule must be checked.
    pub(crate) key: RoleKey,

    /// Field validation that must succeed before writing the assignment.
    pub(crate) field_validation: Result<(), InvalidInput>,
}

impl From<RoleKey> for RequestedRole {
    fn from(key: RoleKey) -> Self {
        Self {
            key,
            field_validation: Ok(()),
        }
    }
}

/// The assignment returned after granting a role to an account.
#[derive(Debug)]
pub struct RoleGrantData {
    /// Account receiving the role.
    pub user_id: Ulid,

    /// The assigned role.
    pub role: RoleKey,

    /// Whether this grant inserted a new assignment.
    pub created: bool,
}

/// The actor and recipient approved for a role grant.
///
/// [`Policy::Requires`] declares `roles.grant` for both permit issuance and
/// the write transaction. Once the issuer checks permission, the policy
/// decodes the recipient from the route and rejects a grant to the actor.
/// The [action](crate::GrantRoleAction) locks the eligible recipient and
/// one assigned role with both the permission and a direct rule for the requested key.
///
/// # Start with the authenticated actor
///
/// Register [`api_credentials`](crate::api_credentials()) and extract
/// [`ActingUser`](crate::ActingUser) for the same account type. If the
/// request uses a bearer token, its scopes must include `roles.grant`.
/// In an application test, sign in through `POST /api/sessions` and send the
/// returned cookie to the grant route. The roles package's own test host uses
/// `acting_as` with its registered account type. In both cases the request
/// extractor supplies the actor.
///
/// ```compile_fail,E0308
/// # use laravel::{auth::Authenticatable, str::Ulid};
/// # use roles::ActingUser;
/// fn impersonate<U: Authenticatable<Id = Ulid>>(user: U) -> ActingUser<U> {
///     user
/// }
/// ```
///
/// # Keep the approved accounts together
///
/// A `GrantRoles` value holds two IDs. Wrapping those IDs in a permit by
/// hand would skip the permission and self-grant checks. Rust rejects the
/// struct literal because [`Permit`](crate::Permit)'s fields are private.
/// Call `actor.permit::<GrantRoles>(Ok(Params(recipient))).await?` to have
/// the policy check both accounts.
///
/// ```compile_fail,E0451
/// # use roles::{GrantRoles, Permit};
/// fn redirect(old: Permit<GrantRoles>, approved: GrantRoles) -> Permit<GrantRoles> {
///     Permit { approved, ..old }
/// }
/// ```
///
/// The following assignment would redirect a grant to the actor after the
/// policy had approved a different recipient. Even a `mut` permit gives
/// only a shared reference through its request-checked `target()` method. To grant to a
/// different account, request a permit for that recipient.
///
/// ```compile_fail,E0594
/// # use roles::{GrantRoles, Permit};
/// async fn redirect(permit: &Permit<GrantRoles>) -> laravel::Result<()> {
///     let target = permit.target()?;
///     target.recipient_id = target.actor_id;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct GrantRoles {
    /// The authenticated account granting the role.
    pub actor_id: Ulid,

    /// The other account receiving the role.
    pub recipient_id: Ulid,
}

impl GrantRoles {
    /// The permission required to assign roles to another account.
    pub const PERMISSION: Permission = <Self as PermissionKey>::PERMISSION;
}

impl PermissionKey for GrantRoles {
    const PERMISSION: Permission = Permission::new("roles.grant");
}

/// The recipient supplied by a route or an explicit permit request.
/// The policy decodes route text and reports input errors only after checking permission.
#[derive(Debug)]
pub struct GrantRecipient(laravel::Result<Recipient>);

/// Explicit callers can supply an ID without converting it back to route text.
#[derive(Debug)]
enum Recipient {
    /// Route parameter awaiting ULID validation.
    Route(String),

    /// Recipient already identified by the caller.
    Id(Ulid),
}

impl From<laravel::Result<Params<Ulid>>> for GrantRecipient {
    fn from(recipient: laravel::Result<Params<Ulid>>) -> Self {
        Self(recipient.map(|Params(id)| Recipient::Id(id)))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for GrantRecipient {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let recipient = Params::<String>::from_request_parts(parts, state)
            .await
            .map(|Params(id)| Recipient::Route(id));

        Ok(Self(recipient))
    }
}

impl Policy for GrantRoles {
    type Requires = Self;

    type Input = GrantRecipient;
    type Target = Self;

    async fn authorize_target(actor: &UserPermissions, GrantRecipient(input): Self::Input) -> laravel::Result<Self> {
        let recipient_id = match input? {
            Recipient::Route(id) => parse_ulid(&id).map_err(|_invalid_ulid| laravel::abort(404))?,
            Recipient::Id(id) => id,
        };

        actor
            .authorize(RolePolicy::is_different_recipient, recipient_id)
            .await?;

        Ok(Self {
            actor_id: actor.id(),
            recipient_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use laravel::{http::StatusCode, routing::Params, testing::prelude::*};

    use crate::{
        permit::{Actor, ResolvePermissionsAction},
        repository::MockRolesRepository,
        testing::{TestAccount, VIEW_REPORTS, mock_roles_app},
    };

    use super::GrantRoles;

    /// Direct permit issuance uses the registered permission lookup and enforces the recipient rule.
    #[laravel::test(app = mock_roles_app)]
    async fn grant_permits_require_current_permission_and_a_different_recipient(
        app: Application,
    ) -> laravel::Result<()> {
        Actor::<_, MockRolesRepository>::in_request(TestAccount::new(), async |actor| {
            let actor_id = actor.user().id;

            let recipient = TestAccount::new().id;

            let mut repository = MockRolesRepository::new();

            repository
                .expect_permissions()
                .withf(move |_, id| *id == actor_id)
                .times(2)
                .returning(|_, _| Ok(vec![GrantRoles::PERMISSION]));

            repository
                .expect_permissions()
                .withf(move |_, id| *id == actor_id)
                .once()
                .returning(|_, _| Ok(vec![VIEW_REPORTS]));

            app.swap(ResolvePermissionsAction { repository });

            let permit = actor.permit::<GrantRoles>(Ok(Params(recipient))).await?;

            let target = permit.target()?;
            assert_eq!((target.actor_id, target.recipient_id), (actor_id, recipient));

            for target in [actor_id, recipient] {
                let denied = actor.permit::<GrantRoles>(Ok(Params(target))).await;

                assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));
            }

            Ok(())
        })
        .await
    }
}
