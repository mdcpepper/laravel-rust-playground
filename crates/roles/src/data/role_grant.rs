//! Role grants, their authorized recipients, and the resulting assignments.

use laravel::{auth::Authorizable, routing::Params, str::Ulid};

use crate::{Permission, Policy, RoleKey, RolePolicy, UserPermissions};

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
/// The actor must have `roles.grant` and the recipient must be someone
/// else. In the write transaction, the service checks the recipient and
/// locks an assigned role with both the permission and a direct rule for the requested key.
///
/// # Start with the authenticated actor
///
/// A loaded account could be the actor, the recipient or any other record.
/// The attempted call below fails at `roles::testing`. That module is
/// internal test code and is unavailable to dependent crates. In a handler,
/// extract [`ActingUser`](crate::ActingUser) from the request. In an HTTP
/// test, sign in the fixture with `acting_as` and exercise the route.
///
/// ```compile_fail
/// # use laravel::{auth::Authenticatable, routing::Params, str::Ulid};
/// # use roles::GrantRoles;
/// # async fn grant<U: Authenticatable<Id = Ulid>>(user: U, recipient: Ulid) -> laravel::Result<()> {
/// roles::testing::acting_user(user).permit::<GrantRoles>(Ok(Params(recipient))).await?;
/// # Ok(())
/// # }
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
/// fn forge(approved: GrantRoles) -> Permit<GrantRoles> {
///     Permit { approved, requirement: std::marker::PhantomData }
/// }
/// ```
///
/// The following assignment would redirect a grant to the actor after the
/// policy had approved a different recipient. Even a `mut` permit gives
/// only a shared reference to the target through `Deref`. To grant to a
/// different account, request a permit for that recipient.
///
/// ```compile_fail,E0594
/// # use roles::{GrantRoles, Permit};
/// fn redirect(mut permit: Permit<GrantRoles>) {
///     permit.recipient_id = permit.actor_id;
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
    pub const PERMISSION: Permission = Permission::new("roles.grant");
}

impl Policy for GrantRoles {
    type Input = laravel::Result<Params<Ulid>>;
    type Target = Self;

    async fn authorize(actor: &UserPermissions, input: Self::Input) -> laravel::Result<Self> {
        if input.is_err() {
            actor
                .authorize(RolePolicy::has_permission, GrantRoles::PERMISSION)
                .await?;
        }

        let Params(recipient_id) = input?;

        actor.authorize(RolePolicy::grant, recipient_id).await?;

        Ok(Self {
            actor_id: actor.id,
            recipient_id,
        })
    }
}

impl crate::Permit<GrantRoles> {
    /// Issues a grant permit after checking the domain recipient or its deferred input error.
    ///
    /// # Errors
    ///
    /// Returns a policy denial or invalid recipient error.
    pub(crate) async fn for_recipient(
        actor: &UserPermissions,
        recipient: laravel::Result<Ulid>,
    ) -> laravel::Result<Self> {
        Self::issue(actor, recipient.map(Params)).await
    }
}
