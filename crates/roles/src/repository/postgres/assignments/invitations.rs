//! Approving the role powers offered to an invitee and applying them during activation.

use kernel::database::postgres_transaction;
use std::collections::{BTreeMap, BTreeSet};

use laravel::db::Json;
use serde::{Deserialize, Serialize};

use laravel::{db::Transaction, str::Ulid, validation};

use kernel::parse_ulid;

use crate::{
    And, GrantRoles, Permission, PermissionKey, Permit, Policy, RoleKey,
    invitation_powers::{self, Comparison, RolePowers},
    repository::postgres::permissions,
};

use super::{grants::lock_grant_paths, insert_assignments};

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
        let powers = policy.reachable_powers(requested).await?;

        let known: Vec<_> = requested
            .iter()
            .filter(|key| key.is_valid() && powers.contains_key(*key))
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
        let current = policy.reachable_powers(&self.requested).await?;

        let current = snapshot_rows(&current);
        let requested: Vec<_> = self.requested.iter().map(RoleKey::as_str).collect();

        let comparison = invitation_powers::compare(&requested, &current, &snapshot_rows(&self.powers));

        if comparison == Comparison::MissingRole {
            return Ok(InvitationApproval::ChangedPowers);
        }

        let targets: Vec<_> = self.requested.iter().collect();

        if !lock_grant_paths(policy.tx, inviter, &targets).await? {
            return Ok(InvitationApproval::MissingGrant);
        }

        if comparison == Comparison::Expanded {
            return Ok(InvitationApproval::ChangedPowers);
        }

        Ok(InvitationApproval::Approved)
    }
}

/// Borrows every entry of the stored or current graph using the same stable key representation.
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

        if let Some(policy) = &roles
            && policy.recheck(LockedRolePolicy::lock(tx).await?, inviter).await? != InvitationApproval::Approved
        {
            return Ok(None);
        }

        if !permissions::lock(tx, inviter, InvitationPermission::PERMISSION).await? {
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
    /// Holds both policy tables stable, including keys and edges that do not exist yet.
    ///
    /// # Errors
    ///
    /// Propagates a PostgreSQL lock failure.
    pub async fn lock(tx: &'tx mut Transaction<'conn>) -> laravel::Result<Self> {
        let tx = postgres_transaction(tx)?;
        tx.query("LOCK TABLE role_permissions, role_grant_rules IN SHARE MODE")
            .statement()
            .await?;

        Ok(Self { tx })
    }

    /// Reads the effective graph from the requested roots. PostgreSQL's recursive UNION visits each key once.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the graph cannot be read.
    async fn reachable_powers(&mut self, roots: &BTreeSet<RoleKey>) -> laravel::Result<BTreeMap<RoleKey, Powers>> {
        let roots: Vec<_> = roots
            .iter()
            .filter(|key| key.is_valid())
            .map(|key| key.as_str().to_owned())
            .collect();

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

        rows.into_iter()
            .map(|row| {
                Ok((
                    row.key,
                    Powers {
                        permissions: row.permissions.0,
                        targets: row.targets.0,
                    },
                ))
            })
            .collect()
    }
}
