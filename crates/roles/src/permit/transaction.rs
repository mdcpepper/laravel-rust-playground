//! Transaction-bound permission checks for protected storage operations.

use laravel::db::Transaction;

use super::{Permit, Policy};

/// An action's approved target paired with the transaction that checked its permission.
/// Use [`ReadPermit::check`] for a read or [`WritePermit::lock`] for a write.
/// Both recheck current grants within the original credential's limits.
/// Storage calls [`into_parts`](Self::into_parts) to obtain the transaction
/// and target together. That final check rejects a different or ended request.
///
/// Construction requires the issuer even for a caller holding both ingredients.
///
/// ```compile_fail,E0451
/// # use laravel::db::Transaction;
/// # use roles::{ManageRoles, Permit, WritePermit};
/// fn unchecked<'tx, 'conn, 'req>(
///     tx: &'tx mut Transaction<'conn>,
///     permit: &'req Permit<ManageRoles>,
/// ) -> WritePermit<'tx, 'conn, 'req, ManageRoles> {
///     WritePermit { tx, permit }
/// }
/// ```
///
/// A request permit alone cannot open a protected repository operation.
///
/// ```compile_fail,E0308
/// # use roles::{ManageRoles, Permit, ReadPermit};
/// # fn read(_: ReadPermit<'_, '_, '_, ManageRoles>) {}
/// fn unchecked(request: &Permit<ManageRoles>) {
///     read(request);
/// }
/// ```
///
/// Using the proof after committing its transaction fails the borrow check.
///
/// ```compile_fail,E0505
/// # use laravel::db::Transaction;
/// # use roles::{ManageRoles, Permit, WritePermit};
/// async fn reuse(mut tx: Transaction<'_>, request: &Permit<ManageRoles>) -> laravel::Result<()> {
///     let write = WritePermit::lock(request, &mut tx).await?;
///     tx.commit().await?;
///     write.into_parts()?;
///     Ok(())
/// }
/// ```
///
/// An unlocked read cannot authorize a write, even for the same policy.
///
/// ```compile_fail,E0308
/// # use roles::{ManageRoles, ReadPermit, WritePermit};
/// # fn create(_: WritePermit<'_, '_, '_, ManageRoles>) {}
/// fn unlocked(read: ReadPermit<'_, '_, '_, ManageRoles>) {
///     create(read);
/// }
/// ```
#[derive(Debug)]
pub struct TransactionPermit<'tx, 'conn, 'request, P: Policy, const LOCKED: bool> {
    /// Exclusive borrow of the transaction used by the issuer.
    tx: &'tx mut Transaction<'conn>,

    /// Request authority binding this action to the actor and approved target.
    permit: &'request Permit<P>,
}

/// Authority for a read checked in the borrowed transaction.
pub type ReadPermit<'tx, 'conn, 'request, P> = TransactionPermit<'tx, 'conn, 'request, P, false>;

/// Authority for a write with a supporting grant locked in the borrowed transaction.
pub type WritePermit<'tx, 'conn, 'request, P> = TransactionPermit<'tx, 'conn, 'request, P, true>;

impl<'tx, 'conn, 'request, P: Policy> ReadPermit<'tx, 'conn, 'request, P> {
    /// Rechecks the authenticated actor's permission before opening a protected read.
    ///
    /// # Errors
    ///
    /// Returns a request or permission denial, or a storage error.
    pub async fn check(permit: &'request Permit<P>, tx: &'tx mut Transaction<'conn>) -> laravel::Result<Self> {
        permit.require_in(tx).await?;

        Ok(Self { tx, permit })
    }
}

impl<'tx, 'conn, 'request, P: Policy> WritePermit<'tx, 'conn, 'request, P> {
    /// Locks a supporting grant for the authenticated actor in the write transaction.
    ///
    /// # Errors
    ///
    /// Returns a request or permission denial, or a storage error.
    pub async fn lock(permit: &'request Permit<P>, tx: &'tx mut Transaction<'conn>) -> laravel::Result<Self> {
        permit.lock_in(tx).await?;

        Ok(Self { tx, permit })
    }
}

impl<'tx, 'conn, 'request, P: Policy, const LOCKED: bool> TransactionPermit<'tx, 'conn, 'request, P, LOCKED> {
    /// Consumes the proof to open storage on its transaction and approved target.
    ///
    /// # Errors
    ///
    /// Returns 403 outside the request that obtained the permit.
    pub fn into_parts(self) -> laravel::Result<(&'tx mut Transaction<'conn>, &'request P::Target)> {
        Ok((self.tx, self.permit.target()?))
    }
}
