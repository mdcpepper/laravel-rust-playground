//! Rechecking the original inviter's authority against the issue-time offer.
//!
//! The repository supplies the assignments, permissions and direct rules locked
//! for one inviter. The policy snapshot can contain unrelated roles. Only powers
//! reachable today from the stored requested keys count against the offer.

use vstd::prelude::*;

use super::{Comparison, RolePowers, compare, snapshot};
#[cfg(verus_only)]
use super::{
    covered, present,
    reachable::{complete, exact, reachable, targets},
    unique, was_offered,
};
#[cfg(verus_only)]
use crate::permission_rule::{name, names};
use crate::{Permission, grant_paths::GrantPaths, permission_rule::in_scope};

verus! {

/// Outcome of comparing current grant authority with the original invitation.
#[derive(Debug, PartialEq, Eq)]
pub enum InvitationApproval {
    /// The inviter may still offer every requested assignment.
    Approved,

    /// A requested role lacks a direct grant path from the inviter.
    MissingGrant,

    /// A requested role disappeared or a reachable role gained powers.
    ChangedPowers,
}

/// The invite lock is for the original inviter's `users.invite` within the
/// current credential. Guests use the stored inviter without a bearer limit.
/// A roleless invitation has no role review. It still needs the invite lock.
/// A bearer resending an offer needs the grant scope in addition to that lock.
pub(crate) fn authorize(
    invite_locked: bool, scopes: Option<&[Permission]>, grant: Permission, roles: Option<InvitationApproval>,
) -> (decision: Option<InvitationApproval>)
    ensures
        decision.is_some() == (invite_locked && (roles.is_none() || scopes.is_none()
            || names(scopes.unwrap()@).contains(name(grant)))),
        decision.is_some() ==> decision.unwrap() == roles.unwrap_or(InvitationApproval::Approved),
        (decision == Some(InvitationApproval::Approved)) == (invite_locked && (roles.is_none()
            || (roles == Some(InvitationApproval::Approved)
                && (scopes.is_none() || names(scopes.unwrap()@).contains(name(grant)))))),
{
    if !invite_locked {
        return None;
    }

    match roles {
        None => Some(InvitationApproval::Approved),
        Some(result) if in_scope(scopes, grant) => Some(result),
        Some(_) => None,
    }
}

/// A reduction may drop whole descendants, permissions or effective rules.
/// Every remaining power must have been offered on that same role.
pub(crate) closed spec fn within_offer(
    requested: Seq<&str>, policy: Seq<RolePowers<'_>>, offered: Seq<RolePowers<'_>>, grant: &str,
) -> bool {
    forall|i: int| #![auto] 0 <= i < policy.len() && reachable(policy, requested, grant, policy[i].key)
        ==> covered(offered, policy[i].key@, policy[i].permissions@, targets(policy[i], grant))
}

/// Checks the same requested keys against the direct witnesses and the
/// reachable graph. An incomplete policy read is a storage failure.
pub(crate) fn review(
    requested: &[&str], policy: &[RolePowers<'_>], offered: &[RolePowers<'_>],
    paths: &GrantPaths, grant: &str,
) -> (result: Option<InvitationApproval>)
    requires unique(policy@), unique(offered@),
    ensures
        complete(policy@, grant) ==> result.is_some(),
        result.is_some() ==> {
            let exist = forall|i: int| #![auto] 0 <= i < requested.len() ==> present(policy@, requested@[i]);
            let direct = paths.supports(requested@);
            let within = within_offer(requested@, policy@, offered@, grant);
            let outcome = result.unwrap();

            &&& (outcome is Approved) == (exist && direct && within)
            &&& (outcome is MissingGrant) == (exist && !direct)
            &&& (outcome is ChangedPowers) == (!exist || (direct && !within))
        },
{
    let current = snapshot(requested, policy, grant)?;
    let comparison = compare(requested, &current, offered);

    proof {
        assert((forall|i: int| #![auto] 0 <= i < current.len() ==> was_offered(offered@, current@[i]))
            == within_offer(requested@, policy@, offered@, grant)) by {
            assert forall|i: int| #![auto] 0 <= i < current.len()
                && within_offer(requested@, policy@, offered@, grant)
                implies was_offered(offered@, current@[i]) by {
                let j = choose|j: int| #![auto] 0 <= j < policy.len() && policy@[j].key@ == current@[i].key@;

                assert(exact(current@[i], policy@[j], grant));
                assert(present(current@, policy@[j].key));
                assert(reachable(policy@, requested@, grant, policy@[j].key));
                assert(covered(offered@, policy@[j].key@, policy@[j].permissions@, targets(policy@[j], grant)));
            }
            assert forall|i: int| #![auto] 0 <= i < policy.len()
                && reachable(policy@, requested@, grant, policy@[i].key)
                && (forall|j: int| #![auto] 0 <= j < current.len() ==> was_offered(offered@, current@[j]))
                implies covered(offered@, policy@[i].key@, policy@[i].permissions@, targets(policy@[i], grant)) by {

                assert(present(current@, policy@[i].key));

                let j = choose|j: int| #![auto] 0 <= j < current.len() && current@[j].key@ == policy@[i].key@;
                assert(exact(current@[j], policy@[i], grant));
            }
        }
    }

    if matches!(comparison, Comparison::MissingRole) {
        Some(InvitationApproval::ChangedPowers)
    } else if !paths.covers(requested) {
        Some(InvitationApproval::MissingGrant)
    } else if matches!(comparison, Comparison::Expanded) {
        Some(InvitationApproval::ChangedPowers)
    } else {
        Some(InvitationApproval::Approved)
    }
}

} // verus!
