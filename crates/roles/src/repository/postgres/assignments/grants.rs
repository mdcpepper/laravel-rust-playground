//! Direct grant choices and role assignment under a locked grant path.

use sqlx::Postgres;

use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
    validation,
};

use kernel::database::postgres_transaction;

use crate::{GrantRoles, Permit, RequestedRole, RoleGrantData, RoleKey};

/// A specific role assignment approved under the recipient and grant-path locks.
#[derive(Debug)]
pub struct LockedGrant<'tx, 'conn> {
    /// Transaction holding the recipient and grant-path locks.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Account receiving the assignment.
    recipient_id: Ulid,

    /// Catalog role approved by the actor's direct rule.
    role: RoleKey,
}

impl<'tx, 'conn> LockedGrant<'tx, 'conn> {
    /// Reauthorizes the actor and recipient bound by the request permit.
    ///
    /// # Errors
    ///
    /// Returns a request denial or an error checking the grant.
    pub(crate) async fn for_permit(
        tx: &'tx mut AnyTransaction<'conn>,
        permit: &Permit<GrantRoles>,
        role: laravel::Result<RequestedRole>,
    ) -> laravel::Result<Self> {
        let target = permit.require_in(tx).await?;
        let tx = postgres_transaction(tx)?;

        if !super::lock_recipient(tx, target.recipient_id).await? {
            return Err(laravel::abort(404));
        }

        let requested = role?;

        if !requested.key.is_valid() {
            validation::invalid!(role => "The selected role is invalid.");
        }

        let catalog_role = sqlx::query_file_scalar!("database/queries/find_role.sql", requested.key.as_str())
            .fetch_optional(&mut *tx.native().await?)
            .await?;

        let Some(role) = catalog_role else {
            validation::invalid!(role => "The selected role is invalid.");
        };

        if !lock_grant_paths(tx, target.actor_id, &[&role]).await? {
            return Err(laravel::abort(403));
        }

        requested.field_validation?;

        Ok(Self {
            tx,
            recipient_id: target.recipient_id,
            role,
        })
    }

    /// Inserts the approved assignment on its locked transaction.
    ///
    /// # Errors
    ///
    /// Returns 404 if the recipient disappears, or a storage error.
    pub(in crate::repository::postgres) async fn insert(self) -> laravel::Result<RoleGrantData> {
        match super::insert_assignments(&mut *self.tx.native().await?, self.recipient_id, &[&self.role]).await {
            Ok(created) => Ok(RoleGrantData {
                user_id: self.recipient_id,
                role: self.role,
                created,
            }),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
            Err(error) => Err(error.into()),
        }
    }
}

/// Locks one supporting assignment, grant permission and direct rule for each distinct target in one query.
///
/// # Errors
///
/// Returns a database error if the paths cannot be checked.
pub(super) async fn lock_grant_paths(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Ulid,
    targets: &[&RoleKey],
) -> laravel::Result<bool> {
    if targets.is_empty() {
        return Ok(true);
    }

    loop {
        let granted = sqlx::query_file_scalar!(
            "database/queries/lock_grant_paths.sql",
            actor_id.to_string(),
            targets as &[&RoleKey],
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

    /// Only the writer that holds the lock can insert, and its recipient and role are fixed.
    #[test]
    fn insert_requires_the_checked_transaction_and_recipient() {
        type Grant = LockedGrant<'static, 'static>;
        type Transaction = &'static mut AnyTransaction<'static>;

        fn accepts_checked_grant<F: Future<Output = laravel::Result<RoleGrantData>>>(_: impl FnOnce(Grant) -> F) {}

        let insert = Grant::insert;

        accepts_checked_grant(insert);

        assert_cannot_call!(insert, (&'static Permit<GrantRoles>, RequestedRole));
        assert_cannot_call!(insert, (Grant, Transaction, RequestedRole));
        assert_cannot_call!(insert, (Grant, Ulid, RequestedRole));
    }
}
