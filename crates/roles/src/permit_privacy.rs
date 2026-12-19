//! Compiled as a sibling of `permit` by the privacy check, without `cfg(test)`.

use laravel::{auth::Authenticatable, routing::Params, str::Ulid};

use crate::{ActingUser, Authorized, GrantRoles, Permit, UserPermissions, permit::RequestScope};

/// The control exercises the same types and imports as every forbidden operation.
///
/// Even a sibling handed a replacement request identity must be unable to
/// rebind an actor or permit. Each probe runs in its own compilation so
/// another private field cannot mask an accidentally widened one.
///
/// # Errors
///
/// Propagates authorization and target access errors if called.
#[expect(dead_code, reason = "Only typechecked by the permit privacy check")]
async fn handler<U: Authenticatable<Id = Ulid>>(
    user: U,
    actor: &mut ActingUser<U>,
    authorized: &Authorized<U, GrantRoles>,
    permit: &mut Permit<GrantRoles>,
    claims: &mut UserPermissions,
    _replacement: RequestScope,
) -> laravel::Result<()> {
    let id = user.auth_id();

    let _: Permit<GrantRoles> = actor.permit::<GrantRoles>(Ok(Params(id))).await?;
    let _: &Permit<GrantRoles> = authorized.permit();
    let _: &GrantRoles = permit.target()?;
    let _: Ulid = claims.id();

    #[cfg(probe = "actor")]
    let _ = ActingUser::<U>::new;

    #[cfg(probe = "account")]
    {
        actor.user = user.into();
    }

    #[cfg(probe = "snapshot")]
    let _ = UserPermissions {
        id,
        permissions: vec![GrantRoles::PERMISSION],
    };

    #[cfg(probe = "identity")]
    {
        claims.id = id;
    }

    #[cfg(probe = "permissions")]
    claims.permissions.push(GrantRoles::PERMISSION);

    #[cfg(probe = "issue")]
    let _ = Permit::<GrantRoles>::issue(&_replacement, claims, Ok(Params(id)).into()).await?;

    #[cfg(probe = "target")]
    let _ = &mut permit.approved;

    #[cfg(probe = "principal")]
    let _ = &_replacement.0;

    #[cfg(probe = "verified_account")]
    let _ = std::any::TypeId::of::<crate::permit::VerifiedAccount<U>>();

    #[cfg(probe = "verify")]
    let _ = RequestScope::verified::<U>;

    #[cfg(probe = "install")]
    _replacement.run(async {}).await;

    #[cfg(probe = "task_local")]
    let _ = &crate::permit::CURRENT_REQUEST;

    #[cfg(probe = "current")]
    let _ = RequestScope::current()?;

    #[cfg(probe = "read_actor")]
    let _ = &actor.scope;

    #[cfg(probe = "replace_actor")]
    {
        actor.scope = _replacement;
    }

    #[cfg(probe = "read_permit")]
    let _ = &permit.scope;

    #[cfg(probe = "replace_permit")]
    {
        permit.scope = _replacement;
    }

    Ok(())
}
