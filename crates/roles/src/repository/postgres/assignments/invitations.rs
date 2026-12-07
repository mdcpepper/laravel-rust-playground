//! Approving the role powers offered to an invitee and applying them during activation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sqlx::{Postgres, types::Json};

use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
    validation,
};

use kernel::{database::postgres_transaction, parse_ulid};

use crate::{GrantRoles, Permission, Permit, Policy, RoleKey, UserPermissions, repository::postgres::permissions};

use super::{grants::lock_grant_path, insert_assignment};

/// Requested assignments and the effective policy reachable from them at issue time.
#[derive(Debug, Serialize, Deserialize)]
pub struct InvitationRoles {
    /// Stable keys to assign on acceptance.
    requested: BTreeSet<RoleKey>,

    /// Each reachable role's own permissions and effective outgoing rules.
    powers: BTreeMap<RoleKey, Powers>,
}

impl Policy for InvitationRoles {
    const PERMISSION: Permission = GrantRoles::PERMISSION;
    type Input = Vec<RoleKey>;
    type Target = BTreeSet<RoleKey>;

    fn authorize_target(
        _: &UserPermissions,
        keys: Vec<RoleKey>,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send {
        std::future::ready(Ok(keys.into_iter().collect()))
    }
}

/// Powers held by one role in the reachable delegation graph.
#[derive(Debug, Serialize, Deserialize)]
struct Powers {
    /// Permission keys held directly on the role.
    permissions: BTreeSet<String>,

    /// Direct delegation targets enabled by this role's grant permission.
    targets: BTreeSet<RoleKey>,
}

/// Outcome of comparing current grant authority with the original invitation.
#[derive(Debug, PartialEq, Eq)]
pub enum InvitationApproval {
    /// Every requested role remains grantable within its original powers.
    Approved,

    /// The inviter lost a direct grant path for at least one requested role.
    MissingGrant,

    /// A requested role disappeared or a reachable role gained powers.
    ChangedPowers,
}

impl InvitationRoles {
    /// Locks current policy and approves each direct grant for the authenticated inviter.
    /// Call only for invitations that request roles.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{InvitationRoles, ManageRoles, Permit};
    /// async fn stage(tx: &mut AnyTransaction<'_>, permit: &Permit<ManageRoles>) -> laravel::Result<()> {
    ///     InvitationRoles::approve(tx, permit).await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 for insufficient authority, field errors for invalid keys, or a storage error.
    pub async fn approve(tx: &mut AnyTransaction<'_>, permit: &Permit<Self>) -> laravel::Result<Self> {
        let actor = permit.actor_id()?;

        lock_policy(postgres_transaction(tx)?).await?;

        let requested = permit.lock_in(tx).await?;

        let tx = postgres_transaction(tx)?;

        let powers = reachable_powers(tx, requested).await?;

        let mut invalid = false;

        for key in requested {
            if !key.is_valid() || !powers.contains_key(key) {
                invalid = true;
            } else if !lock_grant_path(tx, actor, key).await? {
                return Err(laravel::abort(403));
            }
        }

        if invalid {
            validation::invalid!(roles => "The selected roles are invalid.");
        }

        Ok(Self {
            requested: requested.clone(),
            powers,
        })
    }

    /// Returns the exact approved keys in response order.
    pub fn requested(&self) -> impl Iterator<Item = &RoleKey> {
        self.requested.iter()
    }

    /// Rechecks every direct grant and compares each remaining role's own powers.
    ///
    /// # Errors
    ///
    /// Propagates a storage failure while locking or checking current policy.
    pub async fn recheck(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        inviter: Ulid,
    ) -> laravel::Result<InvitationApproval> {
        lock_policy(tx).await?;

        let current = reachable_powers(tx, &self.requested).await?;

        if self.requested.iter().any(|key| !current.contains_key(key)) {
            return Ok(InvitationApproval::ChangedPowers);
        }

        for key in &self.requested {
            if !lock_grant_path(tx, inviter, key).await? {
                return Ok(InvitationApproval::MissingGrant);
            }
        }

        for (key, powers) in current {
            if !self.powers.get(&key).is_some_and(|approved| {
                powers.permissions.is_subset(&approved.permissions) && powers.targets.is_subset(&approved.targets)
            }) {
                return Ok(InvitationApproval::ChangedPowers);
            }
        }

        Ok(InvitationApproval::Approved)
    }
}

/// Holds the transaction and exact assignments approved for an activating invitation.
/// The account host exposes the locked pending invitation only to the transaction
/// that validated its code, recipient and original address.
///
/// The writer takes no caller-supplied recipient or roles.
///
/// ```compile_fail,E0061
/// # use roles::InvitationGrantPermit;
/// # use laravel::str::Ulid;
/// async fn redirect(permit: InvitationGrantPermit<'_, '_>, other: Ulid) -> laravel::Result<()> {
///     permit.assign(other).await
/// }
/// ```
#[derive(Debug)]
pub struct InvitationGrantPermit<'tx, 'conn> {
    /// Transaction holding the policy and grant-path locks.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Recipient from the activating invitation.
    recipient: Ulid,

    /// Assignments read from the stored invitation.
    roles: Option<InvitationRoles>,
}

impl<'tx, 'conn> InvitationGrantPermit<'tx, 'conn> {
    /// Rechecks the host's invitation permission on the stored inviter, and any staged grants.
    /// The host view binds the code digest to the transaction that validated the reservation.
    ///
    /// # Errors
    ///
    /// Returns a storage or decoding error. Missing or no longer approved invitations yield `None`.
    pub async fn lock(
        tx: &'tx mut AnyTransaction<'conn>,
        digest: &[u8],
        invite_permission: Permission,
    ) -> laravel::Result<Option<Self>> {
        let tx = postgres_transaction(tx)?;

        let row = sqlx::query_file!("database/queries/activating_invitation.sql", digest)
            .fetch_optional(&mut *tx.native().await?)
            .await?;

        let Some(row) = row else { return Ok(None) };

        let inviter = parse_ulid(&row.inviter).map_err(laravel::Error::msg)?;

        let roles = row.policy.map(|json| json.0);

        if let Some(policy) = &roles
            && policy.recheck(tx, inviter).await? != InvitationApproval::Approved
        {
            return Ok(None);
        }

        if !permissions::lock(tx, inviter, invite_permission).await? {
            return Ok(None);
        }

        Ok(Some(Self {
            tx,
            recipient: parse_ulid(&row.recipient).map_err(laravel::Error::msg)?,
            roles,
        }))
    }

    /// Assigns exactly the stored requested roles to this invitee in the checked transaction.
    ///
    /// # Errors
    ///
    /// Propagates a failed assignment so the activation transaction can roll back.
    pub async fn assign(self) -> laravel::Result<()> {
        let mut connection = self.tx.native().await?;

        for key in self.roles.iter().flat_map(InvitationRoles::requested) {
            insert_assignment(&mut connection, self.recipient, key).await?;
        }

        Ok(())
    }
}

/// Holds both policy tables stable, including keys and edges that do not exist yet.
///
/// # Errors
///
/// Propagates a PostgreSQL lock failure.
async fn lock_policy(tx: &mut Transaction<'_, Postgres>) -> laravel::Result<()> {
    sqlx::query("LOCK TABLE role_permissions, role_grant_rules IN SHARE MODE")
        .execute(&mut *tx.native().await?)
        .await?;

    Ok(())
}

/// Reads the effective graph from the requested roots. PostgreSQL's recursive UNION visits each key once.
///
/// # Errors
///
/// Returns a storage error if the graph cannot be read.
async fn reachable_powers(
    tx: &mut Transaction<'_, Postgres>,
    roots: &BTreeSet<RoleKey>,
) -> laravel::Result<BTreeMap<RoleKey, Powers>> {
    let roots: Vec<_> = roots
        .iter()
        .filter(|key| key.is_valid())
        .map(|key| key.as_str().to_owned())
        .collect();

    let rows = sqlx::query_file!("database/queries/reachable_role_powers.sql", &roots)
        .fetch_all(&mut *tx.native().await?)
        .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            (
                row.key,
                Powers {
                    permissions: row.permissions.into_iter().collect(),
                    targets: row.targets.into_iter().collect(),
                },
            )
        })
        .collect())
}
