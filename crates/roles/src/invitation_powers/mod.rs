//! Constructs and compares invitation snapshots by stable role key.
//! [Traversal](reachable) selects each role's effective powers before comparison.

#![expect(
    clippy::needless_range_loop,
    clippy::indexing_slicing,
    reason = "Verus proves index bounds and uses row indices as witnesses"
)]

use vstd::{hash_map::StringHashMap, hash_set::StringHashSet, prelude::*};

mod authorization;
mod reachable;
pub use authorization::InvitationApproval;
pub(crate) use authorization::{authorize, review};
pub(crate) use reachable::snapshot;

verus! {

/// One role in a policy read or an effective invitation snapshot.
#[derive(Debug)]
pub(crate) struct RolePowers<'a> {
    /// Stable role key.
    pub(crate) key: &'a str,

    /// Permission keys on this role.
    pub(crate) permissions: Vec<&'a str>,

    /// Explicit targets in policy input. Snapshots retain only effective targets.
    pub(crate) targets: Vec<&'a str>,
}

/// How the current reachable graph compares with the invitation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Comparison {
    /// At least one requested assignment no longer exists.
    MissingRole,

    /// An existing root reaches powers outside the offer.
    Expanded,

    /// Every requested role exists and all its reachable powers were offered.
    WithinOffer,
}

/// Compares complete snapshots. A missing requested role takes precedence over a lost grant
/// path on resend. For existing roots, the caller checks grant authority before reporting expansion.
pub(crate) fn compare(
    requested: &[&str],
    current: &[RolePowers<'_>],
    offered: &[RolePowers<'_>],
) -> (result: Comparison)
    requires unique(offered@),
    ensures
        !(result is MissingRole) == (forall|i: int| #![auto] 0 <= i < requested.len() ==> present(current@, requested@[i])),
        (result is WithinOffer) <==> (
            (forall|i: int| #![auto] 0 <= i < requested.len() ==> present(current@, requested@[i]))
            && (forall|i: int| #![auto] 0 <= i < current.len() ==> was_offered(offered@, current@[i]))
        ),
{
    if !requested_exist(requested, current) {
        Comparison::MissingRole
    } else if powers_within(current, offered) {
        Comparison::WithinOffer
    } else {
        Comparison::Expanded
    }
}

/// Membership by string contents across database reads.
spec fn member(keys: Seq<&str>, key: &str) -> bool {
    exists|i: int| #![auto] 0 <= i < keys.len() && keys[i]@ == key@
}

/// Each key in the current list was originally offered.
spec fn within(current: Seq<&str>, offered: Seq<&str>) -> bool {
    forall|i: int| #![auto] 0 <= i < current.len() ==> member(offered, current[i])
}

/// Tests whether all current keys occurred in the offer.
#[verifier::loop_isolation(false)]
fn subset(current: &[&str], offered: &[&str]) -> (ok: bool)
    ensures ok == within(current@, offered@),
{
    let mut keys = StringHashSet::new();

    for k in 0..offered.len()
        invariant
            keys.well_formed(),
            forall|name: Seq<char>| keys@.contains(name) <==> exists|j: int| #![auto] 0 <= j < k && offered@[j]@ == name,
    {
        keys.insert(offered[k].to_owned());
    }

    for i in 0..current.len()
        invariant forall|j: int| #![auto] 0 <= j < i ==> member(offered@, current@[j]),
    {
        if !keys.contains(current[i]) {
            return false;
        }
    }

    true
}

/// Whether the snapshot includes a role with this stable key.
pub(crate) closed spec fn present(rows: Seq<RolePowers<'_>>, key: &str) -> bool {
    exists|i: int| #![auto] 0 <= i < rows.len() && rows[i].key@ == key@
}

/// One definition per stable key, independent of row order.
pub(crate) closed spec fn unique(rows: Seq<RolePowers<'_>>) -> bool {
    forall|i: int, j: int| #![auto] 0 <= i < j < rows.len() ==> rows[i].key@ != rows[j].key@
}

/// A single offered role must cover both kinds of power under this key.
spec fn covered(
    offered: Seq<RolePowers<'_>>, key: Seq<char>, permissions: Seq<&str>, targets: Seq<&str>,
) -> bool {
    exists|j: int| #![auto] {
        &&& 0 <= j < offered.len()
        &&& offered[j].key@ == key
        &&& within(permissions, offered[j].permissions@)
        &&& within(targets, offered[j].targets@)
    }
}

/// The offer includes a matching role with at least these powers.
pub(crate) closed spec fn was_offered(offered: Seq<RolePowers<'_>>, now: RolePowers<'_>) -> bool {
    covered(offered, now.key@, now.permissions@, now.targets@)
}

/// Indexes the rows by their stable keys. The database and stored map supply unique keys.
fn index(rows: &[RolePowers<'_>]) -> (by_key: StringHashMap<usize>)
    ensures
        by_key.well_formed(),
        forall|key: &str| #[trigger] by_key@.contains_key(key@) == present(rows@, key),
        forall|key: Seq<char>| by_key@.contains_key(key) ==> {
            let i = by_key@[key] as int;
            0 <= i < rows.len() && rows@[i].key@ == key
        },
{
    let mut result = StringHashMap::new();

    for i in 0..rows.len()
        invariant
            result.well_formed(),
            forall|j: int| #![auto] 0 <= j < i ==> result@.contains_key(rows@[j].key@),
            forall|key: Seq<char>| result@.contains_key(key) ==> {
                let j = result@[key] as int;
                0 <= j < i && rows@[j].key@ == key
            },
    {
        result.insert(rows[i].key.to_owned(), i);
    }

    result
}

/// Tests root existence separately so resend can distinguish a deleted role from lost authority.
#[verifier::loop_isolation(false)]
fn requested_exist(requested: &[&str], current: &[RolePowers<'_>]) -> (ok: bool)
    ensures ok == (forall|i: int| #![auto] 0 <= i < requested.len() ==> present(current@, requested@[i])),
{
    let roles = index(current);

    for i in 0..requested.len()
        invariant forall|j: int| #![auto] 0 <= j < i ==> present(current@, requested@[j]),
    {
        if !roles.contains_key(requested[i]) {
            return false;
        }
    }

    true
}

/// Compares every reachable role against the offer by stable key.
#[verifier::loop_isolation(false)]
fn powers_within(current: &[RolePowers<'_>], offered: &[RolePowers<'_>]) -> (ok: bool)
    requires unique(offered@),
    ensures ok == (forall|i: int| #![auto] 0 <= i < current.len() ==> was_offered(offered@, current@[i])),
{
    let roles = index(offered);

    for i in 0..current.len()
        invariant forall|k: int| #![auto] 0 <= k < i ==> was_offered(offered@, current@[k]),
    {
        let now = &current[i];

        let Some(&j) = roles.get(now.key) else {
            return false;
        };

        let original = &offered[j];

        if !subset(&now.permissions, &original.permissions) || !subset(&now.targets, &original.targets) {
            return false;
        }
    }

    true
}

} // verus!
