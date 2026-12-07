//! Direct grant choices and role assignment under a locked grant path.

use laravel::{db::Transaction, str::Ulid, validation};
use sqlx::Postgres;

use super::super::permissions;
use crate::{
    GrantRecipient, GrantRoles, RoleGrantData, RoleKey, UserPermissions,
    data::{RequestedRole, RoleDefinition},
};

/// Returns the direct targets the actor can grant and each target's effective powers.
///
/// # Errors
///
/// Returns a storage error if the choices cannot be read.
pub(in crate::repository::postgres) async fn grantable_roles(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Ulid,
) -> laravel::Result<Vec<RoleDefinition>> {
    Ok(sqlx::query_file_as!(
        RoleDefinition,
        "database/queries/grantable_roles.sql",
        actor_id.to_string()
    )
    .fetch_all(&mut *tx.native().await?)
    .await?)
}

/// Checks the actor, locks the eligible recipient, then checks the requested role before insertion.
///
/// # Errors
///
/// Propagates policy denials, recipient and field errors, and database failures.
pub(in crate::repository::postgres) async fn authorize_and_grant(
    tx: &mut Transaction<'_, Postgres>,
    actor: Ulid,
    recipient: laravel::Result<Ulid>,
    role: laravel::Result<RequestedRole>,
) -> laravel::Result<RoleGrantData> {
    let grant = authorize_grant(tx, actor, recipient).await?;

    grant.insert_role(role?).await
}

/// Checks the actor’s general permission and locks the eligible recipient before field validation.
///
/// # Errors
///
/// Propagates lookup errors, policy denials, and invalid recipient input.
async fn authorize_grant<'tx, 'conn>(
    tx: &'tx mut Transaction<'conn, Postgres>,
    actor_id: Ulid,
    recipient: laravel::Result<Ulid>,
) -> laravel::Result<LockedGrant<'tx, 'conn>> {
    let actor = UserPermissions {
        id: actor_id,
        permissions: permissions::for_account(tx, actor_id).await?,
    };

    let target = actor.authorize_target::<GrantRoles>(GrantRecipient(recipient)).await?;

    if !super::lock_recipient(tx, target.recipient_id).await? {
        return Err(laravel::abort(404));
    }

    Ok(LockedGrant {
        tx,
        actor_id,
        recipient_id: target.recipient_id,
    })
}

/// A grant for a locked recipient, awaiting authorization for the specific role.
///
/// Once the recipient is locked, the only choice left for the caller is
/// which role to assign. [`insert_role`](Self::insert_role) takes that request
/// and uses the transaction and recipient held here. This prevents a caller
/// from checking one recipient and writing to another, or opening a second
/// transaction that lacks the lock.
struct LockedGrant<'tx, 'conn> {
    /// Transaction holding the recipient lock.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Actor whose assigned role must authorize the requested key.
    actor_id: Ulid,

    /// Recipient approved by the grant policy after the lock was acquired.
    recipient_id: Ulid,
}

impl LockedGrant<'_, '_> {
    /// Inserts the role for the approved recipient in the transaction that authorized it.
    ///
    /// # Errors
    ///
    /// Returns 422 for an invalid role or 403 without a qualifying path. Storage errors propagate.
    async fn insert_role(self, requested: RequestedRole) -> laravel::Result<RoleGrantData> {
        if !requested.key.is_valid() {
            validation::invalid!(role => "The selected role is invalid.");
        }

        let catalog_role = sqlx::query_file_scalar!("database/queries/find_role.sql", requested.key.as_str())
            .fetch_optional(&mut *self.tx.native().await?)
            .await?;

        let Some(role) = catalog_role else {
            validation::invalid!(role => "The selected role is invalid.");
        };

        if !lock_grant_path(self.tx, self.actor_id, &role).await? {
            return Err(laravel::abort(403));
        }

        requested.field_validation?;

        match super::insert_assignment(&mut *self.tx.native().await?, self.recipient_id, &role).await {
            Ok(created) => Ok(RoleGrantData {
                user_id: self.recipient_id,
                role,
                created,
            }),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
            Err(error) => Err(error.into()),
        }
    }
}

/// Locks one assigned role, its grant permission and its direct rule for the target.
///
/// # Errors
///
/// Returns a database error if the path cannot be checked.
pub(super) async fn lock_grant_path(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Ulid,
    target: &RoleKey,
) -> laravel::Result<bool> {
    loop {
        let granted = sqlx::query_file_scalar!(
            "database/queries/lock_grant_path.sql",
            actor_id.to_string(),
            target.as_str()
        )
        .fetch_one(&mut *tx.native().await?)
        .await?;

        if let Some(granted) = granted {
            return Ok(granted);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Permit;
    use laravel::db::AnyTransaction;

    /// A second matching implementation makes type inference fail if the function accepts these arguments.
    macro_rules! assert_cannot_call {
        ($function:expr, ($($argument:ty),+)) => {{
            trait RejectsArguments<Marker> {
                fn check(&self) {}
            }

            impl<F> RejectsArguments<()> for F {}
            impl<F, R> RejectsArguments<bool> for F where F: FnOnce($($argument),+) -> R {}

            $function.check();
        }};
    }

    /// Only the writer that holds the lock can insert, and it accepts just the requested role.
    #[test]
    fn insert_requires_the_checked_transaction_and_recipient() {
        type Grant = LockedGrant<'static, 'static>;
        type Transaction = &'static mut AnyTransaction<'static>;

        fn accepts_checked_grant<F: Future<Output = laravel::Result<RoleGrantData>>>(
            _: impl FnOnce(Grant, RequestedRole) -> F,
        ) {
        }

        let insert = Grant::insert_role;

        accepts_checked_grant(insert);

        assert_cannot_call!(insert, (&'static Permit<GrantRoles>, RequestedRole));
        assert_cannot_call!(insert, (Grant, Transaction, RequestedRole));
        assert_cannot_call!(insert, (Grant, Ulid, RequestedRole));
    }
}
