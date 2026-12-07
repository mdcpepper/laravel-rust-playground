//! Direct grant choices and role assignment under a locked grant path.

use sqlx::Postgres;

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::{AnyTransaction, Transaction},
    str::Ulid,
    validation,
};

use kernel::database::postgres_transaction;

use crate::{
    GrantRecipient, GrantRoles, Permit, RoleGrantData, RoleKey, UserPermissions,
    data::{RequestedRole, RoleDefinition},
};

use super::super::permissions;

/// The authenticated grantor and transaction that checked access to their role choices.
#[derive(Debug)]
pub struct GrantableRolesRead<'tx, 'conn> {
    /// Transaction that resolved grant authority.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Account whose direct rules determine the choices.
    actor_id: Ulid,
}

impl<'tx, 'conn> GrantableRolesRead<'tx, 'conn> {
    /// Checks the signed-in account's grant permission on the transaction used to list choices.
    ///
    /// # Errors
    ///
    /// Returns 403 without grant permission, or a storage or decoding error.
    pub(crate) async fn check<U: Authenticatable<Id = Ulid>>(
        tx: &'tx mut AnyTransaction<'conn>,
        actor: &Authenticated<U>,
    ) -> laravel::Result<Self> {
        let actor_id = actor.0.auth_id();

        GrantRoles::PERMISSION.require_in(tx, actor_id).await?;

        let tx = postgres_transaction(tx)?;

        Ok(Self { tx, actor_id })
    }

    /// Reads the actor's direct choices and each target's effective powers.
    ///
    /// # Errors
    ///
    /// Propagates storage errors.
    pub(in crate::repository::postgres) async fn list(self) -> laravel::Result<Vec<RoleDefinition>> {
        Ok(sqlx::query_file_as!(
            RoleDefinition,
            "database/queries/grantable_roles.sql",
            self.actor_id.to_string()
        )
        .fetch_all(&mut *self.tx.native().await?)
        .await?)
    }
}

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
    /// Authorizes a grant requested by the signed-in account.
    ///
    /// # Errors
    ///
    /// Propagates policy denials, recipient and field errors, and database failures.
    pub(crate) async fn for_actor<U: Authenticatable<Id = Ulid>>(
        tx: &'tx mut AnyTransaction<'conn>,
        actor: &Authenticated<U>,
        recipient: laravel::Result<Ulid>,
        role: laravel::Result<RequestedRole>,
    ) -> laravel::Result<Self> {
        Self::lock(tx, actor.0.auth_id(), recipient, role).await
    }

    /// Reauthorizes the actor and recipient bound by the request permit.
    ///
    /// # Errors
    ///
    /// Returns a request denial or an error checking the grant.
    pub(crate) async fn for_permit(
        tx: &'tx mut AnyTransaction<'conn>,
        permit: &Permit<GrantRoles>,
        role: RoleKey,
    ) -> laravel::Result<Self> {
        let target = permit.target()?;

        Self::lock(tx, target.actor_id, Ok(target.recipient_id), Ok(role.into())).await
    }

    /// Checks the actor, locks the eligible recipient and authorizes the requested role.
    ///
    /// # Errors
    ///
    /// Propagates policy denials, recipient and field errors, and database failures.
    async fn lock(
        tx: &'tx mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Ulid>,
        role: laravel::Result<RequestedRole>,
    ) -> laravel::Result<Self> {
        let tx = postgres_transaction(tx)?;

        let actor = UserPermissions {
            id: actor_id,
            permissions: permissions::for_account(tx, actor_id).await?,
        };

        let target = actor.authorize_target::<GrantRoles>(GrantRecipient(recipient)).await?;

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

        if !lock_grant_path(tx, actor_id, &role).await? {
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
        match super::insert_assignment(&mut *self.tx.native().await?, self.recipient_id, &self.role).await {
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
