//! Role grants, their authorized recipients, and the resulting assignments.

use laravel::{auth::Authorizable, routing::Params, str::Ulid};

use crate::{Permission, Policy, RoleKey, RolePolicy, UserPermissions};

/// Authorizes the initial role grants for a newly invited staff account.
#[derive(Debug)]
pub struct CreateStaff;

impl CreateStaff {
    /// Permission required to create staff and assign their initial roles.
    pub const PERMISSION: Permission = Permission::new("staff.create");
}

impl Policy for CreateStaff {
    type Input = ();
    type Target = Ulid;

    async fn authorize(actor: &UserPermissions, (): ()) -> laravel::Result<Ulid> {
        actor.authorize(RolePolicy::has_permission, Self::PERMISSION).await?;

        Ok(actor.id())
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
/// An account model alone cannot issue a grant permit through a test fixture.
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
/// A caller cannot issue a grant permit from account IDs.
///
/// ```compile_fail,E0451
/// # use roles::{GrantRoles, Permit};
/// # fn forge(approved: GrantRoles) -> Permit<GrantRoles> {
/// Permit { approved, requirement: std::marker::PhantomData }
/// # }
/// ```
///
/// Both account IDs are read-only once the permit is issued.
///
/// ```compile_fail,E0594
/// # use roles::{GrantRoles, Permit};
/// # fn redirect(mut permit: Permit<GrantRoles>) {
/// permit.recipient_id = permit.actor_id;
/// # }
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
