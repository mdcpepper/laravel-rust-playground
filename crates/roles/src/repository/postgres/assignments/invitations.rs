//! Approving the role powers offered to an invitee and applying them during activation.
//!
//! The verified [decision](crate::invitation_powers) relies on the host and
//! PostgreSQL to establish invitation identity and liveness. On resend the
//! host locks the pending account and invitation for the permit's route ID,
//! matches the original address and inviter to that account and actor, and
//! passes the stored offer unchanged. Rotation changes only the digest,
//! encrypted code and delivery time. The host checks the original deadline
//! after lock waits and again after rotation.
//!
//! On acceptance the unique digest identifies a pending account at its
//! original address. The host stamps the locked invitation with the current
//! transaction ID. Only that transaction can read its inviter, recipient and
//! offer through the activation view. Activation rechecks expiry before
//! consuming the code. Expiry or any other error must roll back staged grants.
//!
//! Both paths keep the reservation, policy and grant locks on the same
//! transaction through the write. The caller must neither change those facts
//! nor roll back to an earlier savepoint between approval and use.

use std::collections::{BTreeMap, BTreeSet};

use laravel::{
    db::{Json, Transaction},
    str::Ulid,
    validation,
};
use serde::{Deserialize, Serialize};

use kernel::{database::postgres_transaction, parse_ulid};

use crate::{
    And, GrantRoles, Permission, PermissionKey, PermissionRequirement, Permit, Policy, RoleKey,
    invitation_powers::{self, InvitationApproval, RolePowers},
};

use super::{
    grants::{lock_grant_evidence, lock_grant_paths},
    insert_assignments,
};

/// The `users.invite` key shared by invitation policies and the activation check.
/// The users package registers and installs this key when the host enables invitations.
#[derive(Debug)]
pub struct InvitationPermission;

impl PermissionKey for InvitationPermission {
    const PERMISSION: Permission = Permission::new("users.invite");
}

/// Requested assignments and the effective policy reachable from them at issue time.
#[derive(Debug, Serialize, Deserialize)]
pub struct InvitationRoles {
    /// Stable keys to assign on acceptance.
    requested: BTreeSet<RoleKey>,

    /// Each reachable role's own permissions and effective outgoing rules.
    powers: BTreeMap<RoleKey, Powers>,
}

/// Policy facts for one role, stored by stable key.
#[derive(Debug, Serialize, Deserialize)]
struct Powers {
    /// Permission keys held directly on the role.
    permissions: BTreeSet<String>,

    /// Configured targets on read. Only enabled targets enter the offer.
    targets: BTreeSet<RoleKey>,
}

impl InvitationApproval {
    /// Rechecks the request actor after the host locks the actor's invitation.
    /// A bearer lacking the additional scope is denied before reading policy.
    ///
    /// # Errors
    ///
    /// Returns 403 for a stale permit, insufficient scope or a lost invitation
    /// grant. Storage and decoding failures propagate.
    pub async fn for_resend<P: Policy<Requires = InvitationPermission>>(
        tx: &mut Transaction<'_>,
        permit: &Permit<P>,
        roles: Option<&InvitationRoles>,
    ) -> laravel::Result<Self> {
        if roles.is_some() {
            permit.require_scope(GrantRoles::PERMISSION)?;
        }

        Self::check(tx, permit.actor_id()?, permit.scopes()?, roles)
            .await?
            .ok_or_else(|| laravel::abort(403))
    }

    /// Both the direct paths and the invitation grant must belong to this
    /// inviter. A guest supplies no credential and cannot choose the inviter.
    ///
    /// # Errors
    ///
    /// Propagates storage failures, including incomplete policy evidence.
    async fn check(
        tx: &mut Transaction<'_>,
        inviter: Ulid,
        scopes: Option<&[Permission]>,
        roles: Option<&InvitationRoles>,
    ) -> laravel::Result<Option<Self>> {
        let review = match roles {
            Some(offer) => Some(offer.recheck(LockedRolePolicy::lock(tx).await?, inviter).await?),
            None => None,
        };

        let locked = InvitationPermission::RULE
            .lock_for_actor(postgres_transaction(tx)?, inviter, scopes)
            .await?;

        Ok(invitation_powers::authorize(
            locked,
            scopes,
            GrantRoles::PERMISSION,
            review,
        ))
    }
}

impl InvitationRoles {
    /// Locks the inviter's `users.invite` and `roles.grant` permissions and a direct grant
    /// path for each requested role. Returns the authenticated inviter and the role powers
    /// the invitation may offer.
    ///
    /// A role manager with `roles.grant` still needs `users.invite` to offer roles.
    ///
    /// ```compile_fail,E0271
    /// # use laravel::db::Transaction;
    /// # use roles::{And, GrantRoles, InvitationRoles, ManageRoles, Permit, Policy, RoleKey};
    /// # use std::collections::BTreeSet;
    /// async fn stage<P>(tx: &mut Transaction<'_>, permit: &Permit<P>) -> laravel::Result<()>
    /// where
    ///     P: Policy<Requires = And<ManageRoles, GrantRoles>, Target = BTreeSet<RoleKey>>,
    /// {
    ///     InvitationRoles::approve(tx, permit).await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// A policy requiring only the invitation key cannot stage roles, even if it approves role keys.
    ///
    /// ```compile_fail,E0271
    /// # use laravel::db::Transaction;
    /// # use roles::{InvitationPermission, InvitationRoles, Permit, Policy, RoleKey};
    /// # use std::collections::BTreeSet;
    /// async fn stage<P>(tx: &mut Transaction<'_>, permit: &Permit<P>) -> laravel::Result<()>
    /// where
    ///     P: Policy<Requires = InvitationPermission, Target = BTreeSet<RoleKey>>,
    /// {
    ///     InvitationRoles::approve(tx, permit).await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 for insufficient authority, field errors for invalid keys, or a storage error.
    pub async fn approve<P>(tx: &mut Transaction<'_>, permit: &Permit<P>) -> laravel::Result<(Ulid, Self)>
    where
        P: Policy<Requires = And<InvitationPermission, GrantRoles>, Target = BTreeSet<RoleKey>>,
    {
        let actor = permit.actor_id()?;

        let mut policy = LockedRolePolicy::lock(tx).await?;

        let requested = permit.lock_in(policy.tx).await?;
        let powers = policy.candidates(requested).await?.offer()?;

        let known: Vec<_> = requested
            .iter()
            .filter(|key| key.is_valid() && powers.contains_key(*key))
            .map(RoleKey::as_str)
            .collect();

        if !lock_grant_paths(policy.tx, actor, &known).await? {
            return Err(laravel::abort(403));
        }

        if known.len() != requested.len() {
            validation::invalid!(roles => "The selected roles are invalid.");
        }

        Ok((
            actor,
            Self {
                requested: requested.clone(),
                powers,
            },
        ))
    }

    /// Returns the exact approved keys in response order.
    pub fn requested(&self) -> impl Iterator<Item = &RoleKey> {
        self.requested.iter()
    }

    /// Rechecks every direct grant and compares each remaining role's own powers.
    ///
    /// An ordinary transaction cannot read the current powers for comparison.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::{db::Transaction, str::Ulid};
    /// # use roles::InvitationRoles;
    /// async fn unchecked(roles: &InvitationRoles, tx: &mut Transaction<'_>, inviter: Ulid) {
    ///     let _ = roles.recheck(tx, inviter).await;
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Propagates a storage failure while locking or checking current policy.
    pub async fn recheck(
        &self,
        mut policy: LockedRolePolicy<'_, '_>,
        inviter: Ulid,
    ) -> laravel::Result<InvitationApproval> {
        let candidates = policy.candidates(&self.requested).await?;
        let paths = lock_grant_evidence(policy.tx, inviter, &candidates.requested).await?;

        invitation_powers::review(
            &candidates.requested,
            &snapshot_rows(&candidates.roles),
            &snapshot_rows(&self.powers),
            &paths,
            GrantRoles::PERMISSION.key(),
        )
        .ok_or_else(incomplete_policy)
    }
}

/// A single policy read, including the requested keys even when some are absent.
#[derive(Debug)]
struct Candidates<'a> {
    /// All requested assignments, independent of catalog membership.
    requested: Vec<&'a str>,

    /// Permissions and unfiltered source-target rules from PostgreSQL.
    roles: BTreeMap<RoleKey, Powers>,
}

impl Candidates<'_> {
    /// Owns the verified rows for storage in the invitation's JSON policy.
    ///
    /// # Errors
    ///
    /// Propagates an incomplete policy read.
    fn offer(&self) -> laravel::Result<BTreeMap<RoleKey, Powers>> {
        Ok(self
            .snapshot()?
            .into_iter()
            .map(|row| {
                let powers = Powers {
                    permissions: row.permissions.into_iter().map(str::to_owned).collect(),
                    targets: row.targets.into_iter().map(RoleKey::new).collect(),
                };

                (RoleKey::new(row.key), powers)
            })
            .collect())
    }

    /// Constructs the effective snapshot to store at issue.
    ///
    /// # Errors
    ///
    /// Rejects an incomplete policy read if an enabled edge has no target row.
    fn snapshot(&self) -> laravel::Result<Vec<RolePowers<'_>>> {
        invitation_powers::snapshot(
            &self.requested,
            &snapshot_rows(&self.roles),
            GrantRoles::PERMISSION.key(),
        )
        .ok_or_else(incomplete_policy)
    }
}

/// A missing successor invalidates the entire policy read.
fn incomplete_policy() -> laravel::Error {
    laravel::Error::msg("Missing target of an effective role grant rule")
}

/// Both maps have one entry per stable key. Transparent `RoleKey` and JSON
/// encoding preserve the string equality required by the comparison proof.
fn snapshot_rows(graph: &BTreeMap<RoleKey, Powers>) -> Vec<RolePowers<'_>> {
    graph
        .iter()
        .map(|(key, powers)| RolePowers {
            key: key.as_str(),
            permissions: powers.permissions.iter().map(String::as_str).collect(),
            targets: powers.targets.iter().map(RoleKey::as_str).collect(),
        })
        .collect()
}

/// Holds the transaction and exact assignments approved for an activating invitation.
///
/// A guest accepts an invitation with a single-use code. The host exposes
/// the locked invitation through `activating_role_invitations` only to the
/// transaction that validated the code, recipient and original address.
/// [`Self::lock`] checks the stored inviter's current grants in that transaction.
/// Neither account needs to sign in for this check.
///
/// [`Self::assign`] takes the recipient and roles from the invitation.
/// The caller cannot redirect the assignment to another account.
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
    tx: &'tx mut Transaction<'conn>,

    /// Recipient from the activating invitation.
    recipient: Ulid,

    /// Assignments read from the stored invitation.
    roles: Option<InvitationRoles>,
}

impl<'tx, 'conn> InvitationGrantPermit<'tx, 'conn> {
    /// Locks the stored inviter's `users.invite` grant even when the invitation offers no roles.
    /// For each offered role, the inviter must still have a direct grant path and the role's
    /// powers must fit within the original offer.
    /// The host view binds the code digest to the transaction that validated the reservation.
    ///
    /// The caller cannot substitute another permission for `users.invite`.
    ///
    /// ```compile_fail,E0061
    /// # use laravel::db::Transaction;
    /// # use roles::{InvitationGrantPermit, ManageRoles};
    /// async fn substitute(tx: &mut Transaction<'_>, digest: &[u8]) -> laravel::Result<()> {
    ///     InvitationGrantPermit::lock(tx, digest, ManageRoles::PERMISSION).await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a storage or decoding error. Missing or no longer approved invitations yield `None`.
    pub async fn lock(tx: &'tx mut Transaction<'conn>, digest: &[u8]) -> laravel::Result<Option<Self>> {
        let tx = postgres_transaction(tx)?;

        let row = kernel::query_file!(
            tx,
            "database/queries/activating_invitation.sql",
            digest;
            select_one_as {
                recipient: String = "recipient!",
                inviter: String = "inviter!",
                policy: Option<Json<InvitationRoles>> = "policy?",
            }
        )
        .await?;

        let Some(row) = row else { return Ok(None) };

        let inviter = parse_ulid(&row.inviter).map_err(laravel::Error::msg)?;

        let roles = row.policy.map(|json| json.0);

        let approval = InvitationApproval::check(tx, inviter, None, roles.as_ref()).await?;

        if approval != Some(InvitationApproval::Approved) {
            return Ok(None);
        }

        Ok(Some(Self {
            tx,
            recipient: parse_ulid(&row.recipient).map_err(laravel::Error::msg)?,
            roles,
        }))
    }

    /// Inserts the invitee's approved roles in one statement. A roleless invitation skips this write.
    ///
    /// # Errors
    ///
    /// Propagates a failed assignment so the activation transaction can roll back.
    pub async fn assign(self) -> laravel::Result<()> {
        let roles: Vec<_> = self.roles.iter().flat_map(InvitationRoles::requested).collect();

        if !roles.is_empty() {
            insert_assignments(self.tx, self.recipient, &roles).await?;
        }

        Ok(())
    }
}

/// Exclusive borrow of the transaction holding the invitation role-policy table locks.
#[derive(Debug)]
pub struct LockedRolePolicy<'tx, 'conn> {
    /// Transaction in which both policy tables are stable.
    tx: &'tx mut Transaction<'conn>,
}

impl<'tx, 'conn> LockedRolePolicy<'tx, 'conn> {
    /// A PostgreSQL `SHARE` lock on `role_permissions` and `role_grant_rules`
    /// excludes concurrent edits, including insertions and cascading changes,
    /// until commit, rollback or rollback to an earlier savepoint. Read policy
    /// after acquiring both locks so a waiting `READ COMMITTED` transaction sees
    /// the winning edit. The caller must keep the locks and leave policy untouched.
    ///
    /// The role catalog itself remains writable. A successful invitation check
    /// has a direct rule referencing every requested key, and every descendant
    /// is a rule target. Their foreign keys prevent those roles disappearing
    /// without a corresponding edit to the locked rules. Assignments are
    /// checked and locked separately by `lock_grant_evidence`.
    ///
    /// # Errors
    ///
    /// Propagates a PostgreSQL lock failure.
    pub async fn lock(tx: &'tx mut Transaction<'conn>) -> laravel::Result<Self> {
        let tx = postgres_transaction(tx)?;

        kernel::query_file!(tx, "database/queries/lock_role_policy.sql").await?;

        Ok(Self { tx })
    }

    /// PostgreSQL supplies the existing valid roots and each candidate's full
    /// permission and rule sets in one statement. The primary keys identify
    /// roles, permission pairs and rule pairs uniquely. The recursive `UNION`
    /// limits the read to candidates along active rules, including cycles.
    /// The verified traversal independently filters the raw rules and checks
    /// for missing successors. It can discard unrelated rows, but relies on
    /// PostgreSQL to report every existing root and every fact for each source.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the graph cannot be read.
    async fn candidates<'a>(&mut self, roots: &'a BTreeSet<RoleKey>) -> laravel::Result<Candidates<'a>> {
        let requested = roots.iter().map(RoleKey::as_str).collect();
        let roots: Vec<_> = roots.iter().filter(|key| key.is_valid()).map(RoleKey::as_str).collect();

        let rows = kernel::query_file!(
            self.tx,
            "database/queries/reachable_role_powers.sql",
            Json(&roots);
            select_as {
                key: RoleKey = "key!",
                permissions: Json<BTreeSet<String>> = "permissions!",
                targets: Json<BTreeSet<RoleKey>> = "targets!",
            }
        )
        .await?;

        let roles = rows
            .into_iter()
            .map(|row| {
                (
                    row.key,
                    Powers {
                        permissions: row.permissions.0,
                        targets: row.targets.0,
                    },
                )
            })
            .collect();

        Ok(Candidates { requested, roles })
    }
}
