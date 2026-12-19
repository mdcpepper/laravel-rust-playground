//! Reachability is the least set containing the existing requested keys and
//! closed under effective grants. The output doubles as a queue. Each discovery
//! belongs to every such set, and exhausting the queue makes the output closed.

use vstd::{hash_set::StringHashSet, prelude::*};

use super::{RolePowers, index};
#[cfg(verus_only)]
use super::{member, present, unique};

verus! {

/// The grant permission enables all of this source's explicit rules.
pub(crate) closed spec fn targets<'a>(role: RolePowers<'a>, grant: &str) -> Seq<&'a str> {
    if member(role.permissions@, grant) { role.targets@ } else { Seq::empty() }
}

/// A set containing the roots and every successor of every included role.
spec fn closed(
    policy: Seq<RolePowers<'_>>, roots: Seq<&str>, grant: &str, keys: Set<Seq<char>>,
) -> bool {
    &&& forall|i: int| #![auto] 0 <= i < roots.len() && present(policy, roots[i]) ==> keys.contains(roots[i]@)
    &&& forall|i: int, j: int| #![auto] 0 <= i < policy.len() && keys.contains(policy[i].key@)
        && 0 <= j < targets(policy[i], grant).len() ==> keys.contains(targets(policy[i], grant)[j]@)
}

/// Membership in the least closed set excludes disconnected cycles.
#[verifier::opaque]
pub(crate) closed spec fn reachable(policy: Seq<RolePowers<'_>>, roots: Seq<&str>, grant: &str, key: &str) -> bool {
    forall|keys: Set<Seq<char>>| #[trigger] closed(policy, roots, grant, keys) ==> keys.contains(key@)
}

/// A complete input has a definition for every effective target.
pub(crate) closed spec fn complete(policy: Seq<RolePowers<'_>>, grant: &str) -> bool {
    forall|i: int, j: int| #![auto] 0 <= i < policy.len() && 0 <= j < targets(policy[i], grant).len()
        ==> present(policy, targets(policy[i], grant)[j])
}

/// Each row preserves its source's own permissions and exactly its enabled edges.
pub(crate) open spec fn exact(row: RolePowers<'_>, source: RolePowers<'_>, grant: &str) -> bool {
    &&& row.key@ == source.key@
    &&& row.permissions@ == source.permissions@
    &&& row.targets@ == targets(source, grant)
}

/// Stable keys independent of the permissions and target lists.
spec fn keys(rows: Seq<RolePowers<'_>>) -> Seq<Seq<char>> {
    rows.map_values(|row: RolePowers<'_>| row.key@)
}

/// The visited keys index the queue, including roles waiting to be expanded.
#[verifier::opaque]
spec fn discovered(
    policy: Seq<RolePowers<'_>>, roots: Seq<&str>, grant: &str,
    rows: Seq<RolePowers<'_>>, seen: Set<Seq<char>>,
) -> bool {
    &&& unique(rows)
    &&& seen == keys(rows).to_set()
    &&& forall|i: int| #![auto] 0 <= i < rows.len() ==> {
        &&& reachable(policy, roots, grant, rows[i].key)
        &&& exists|j: int| #![auto] 0 <= j < policy.len() && exact(rows[i], policy[j], grant)
    }
}

/// Visits existing roots and follows only effective outgoing rules. A missing
/// root stays absent. A missing successor signals an incomplete policy read.
#[verifier::loop_isolation(false)]
pub(crate) fn snapshot<'a>(
    roots: &[&str], policy: &[RolePowers<'a>], grant: &str,
) -> (result: Option<Vec<RolePowers<'a>>>)
    requires unique(policy@),
    ensures
        complete(policy@, grant) ==> result.is_some(),
        result.is_some() ==> {
            let rows = result.unwrap()@;

            &&& unique(rows)
            &&& forall|key: &str| #[trigger] present(rows, key) == reachable(policy@, roots@, grant, key)
            &&& forall|i: int| #![auto] 0 <= i < roots.len() ==>
                present(rows, roots@[i]) == present(policy@, roots@[i])
            &&& forall|i: int| #![auto] 0 <= i < rows.len() ==> present(policy@, rows[i].key)
            &&& forall|i: int, j: int| #![auto] 0 <= i < rows.len() && 0 <= j < policy.len()
                && rows[i].key@ == policy@[j].key@ ==> exact(rows[i], policy@[j], grant)
        },
{
    let roles = index(policy);
    let mut seen = StringHashSet::new();
    let mut rows = Vec::new();

    assert(discovered(policy@, roots@, grant, rows@, seen@)) by {
        reveal(discovered);

        assert(keys(rows@).to_set() =~= seen@);
    }

    for i in 0..roots.len()
        invariant
            seen.well_formed(),
            discovered(policy@, roots@, grant, rows@, seen@),
            forall|j: int| #![auto] 0 <= j < i && present(policy@, roots@[j]) ==> seen@.contains(roots@[j]@),
    {
        if let Some(&source) = roles.get(roots[i]) {
            assert(reachable(policy@, roots@, grant, policy@[source as int].key)) by { reveal(reachable); }

            add(policy, source, grant, &mut rows, &mut seen, Ghost(roots@));
        }
    }

    let mut cursor = 0;

    while cursor < rows.len()
        invariant
            seen.well_formed(),
            discovered(policy@, roots@, grant, rows@, seen@),
            cursor <= rows.len(),
            forall|j: int| #![auto] 0 <= j < roots.len() && present(policy@, roots@[j]) ==> seen@.contains(roots@[j]@),
            forall|i: int, j: int| #![auto] 0 <= i < cursor && 0 <= j < rows@[i].targets.len()
                ==> seen@.contains(rows@[i].targets@[j]@),
        decreases policy.len() - cursor,
    {
        proof { bounded(policy@, roots@, grant, rows@, seen@); }

        let count = rows[cursor].targets.len();

        for j in 0..count
            invariant
                seen.well_formed(),
                discovered(policy@, roots@, grant, rows@, seen@),
                cursor < rows.len(),
                rows@[cursor as int].targets.len() == count,
                forall|k: int| #![auto] 0 <= k < roots.len() && present(policy@, roots@[k]) ==> seen@.contains(roots@[k]@),
                forall|i: int, k: int| #![auto] 0 <= i < cursor && 0 <= k < rows@[i].targets.len()
                    ==> seen@.contains(rows@[i].targets@[k]@),
                forall|k: int| #![auto] 0 <= k < j ==> seen@.contains(rows@[cursor as int].targets@[k]@),
        {
            let target = rows[cursor].targets[j];

            proof { successor(policy@, roots@, grant, rows@, seen@, cursor as int, j as int); }

            let &source = roles.get(target)?;

            assert(reachable(policy@, roots@, grant, policy@[source as int].key)) by { reveal(reachable); }

            add(policy, source, grant, &mut rows, &mut seen, Ghost(roots@));
        }

        cursor += 1;
    }

    proof { reveal(discovered); reveal(reachable); }

    assert(closed(policy@, roots@, grant, seen@));

    Some(rows)
}

/// A role can occupy at most one queue position, including during a cycle.
proof fn bounded(
    policy: Seq<RolePowers<'_>>, roots: Seq<&str>, grant: &str,
    rows: Seq<RolePowers<'_>>, seen: Set<Seq<char>>,
)
    requires discovered(policy, roots, grant, rows, seen),
    ensures rows.len() <= policy.len(),
{
    reveal(discovered);
    keys(rows).unique_seq_to_set();
    keys(policy).lemma_cardinality_of_set();
    assert forall|key: Seq<char>| #[trigger] seen.contains(key) implies keys(policy).to_set().contains(key) by {
        let i = choose|i: int| 0 <= i < rows.len() && keys(rows)[i] == key;
        let j = choose|j: int| #![auto] 0 <= j < policy.len() && exact(rows[i], policy[j], grant);
        assert(keys(policy)[j] == key);
    }
    vstd::set_lib::lemma_len_subset(seen, keys(policy).to_set());
}

/// An enabled successor of a reachable source belongs to every closed set.
proof fn successor(
    policy: Seq<RolePowers<'_>>, roots: Seq<&str>, grant: &str, rows: Seq<RolePowers<'_>>,
    seen: Set<Seq<char>>, i: int, j: int,
)
    requires discovered(policy, roots, grant, rows, seen), 0 <= i < rows.len(), 0 <= j < rows[i].targets.len(),
    ensures
        reachable(policy, roots, grant, rows[i].targets@[j]),
        complete(policy, grant) ==> present(policy, rows[i].targets@[j]),
{
    reveal(discovered);
    reveal(reachable);

    let source = choose|k: int| #![auto] 0 <= k < policy.len() && exact(rows[i], policy[k], grant);

    assert(rows[i].targets@[j] == targets(policy[source], grant)[j]);
}

/// Appends a newly discovered source once, suppressing dormant rules.
fn add<'a>(
    policy: &[RolePowers<'a>], i: usize, grant: &str,
    rows: &mut Vec<RolePowers<'a>>, seen: &mut StringHashSet, Ghost(roots): Ghost<Seq<&str>>,
)
    requires
        old(seen).well_formed(),
        i < policy.len(),
        reachable(policy@, roots, grant, policy@[i as int].key),
        discovered(policy@, roots, grant, old(rows)@, old(seen)@),
    ensures
        final(seen).well_formed(),
        discovered(policy@, roots, grant, final(rows)@, final(seen)@),
        final(seen)@ == old(seen)@.insert(policy@[i as int].key@),
        old(rows).len() <= final(rows).len(),
        forall|k: int| 0 <= k < old(rows).len() ==> final(rows)@[k] == old(rows)@[k],
{
    let source = &policy[i];

    if seen.contains(source.key) {
        assert(seen@.insert(source.key@) =~= seen@);

        return;
    }

    seen.insert(source.key.to_owned());

    rows.push(RolePowers {
        key: source.key,
        permissions: source.permissions.clone(),
        targets: if source.permissions.contains(&grant) { source.targets.clone() } else { Vec::new() },
    });

    proof {
        reveal(discovered);
        assert(exact(rows@.last(), policy@[i as int], grant));
        assert(keys(rows@) =~= keys(old(rows)@).push(source.key@));
        keys(old(rows)@).lemma_push_to_set_commute(source.key@);
        assert(unique(rows@)) by {
            assert forall|k: int| 0 <= k < old(rows).len() implies #[trigger] old(rows)@[k].key@ != source.key@ by {
                assert(keys(old(rows)@)[k] != source.key@);
            }
        }
    };
}

} // verus!

#[cfg(test)]
mod tests {
    use super::{RolePowers, snapshot};
    use crate::{
        GrantRoles,
        invitation_powers::{Comparison, compare},
    };

    /// A missing root is visible to comparison even when the policy read
    /// supplies unrelated rows and the requested keys repeat.
    #[test]
    fn absent_roots_and_disconnected_cycles_do_not_enter_the_offer() {
        let grant = GrantRoles::PERMISSION.key();

        let policy = [
            RolePowers {
                key: "island",
                permissions: vec![grant],
                targets: vec!["island"],
            },
            RolePowers {
                key: "reader",
                permissions: vec!["users.list"],
                targets: vec!["island"],
            },
        ];

        let requested = ["reader", "missing", "reader"];
        let rows = snapshot(&requested, &policy, grant).expect("both policy rows have complete targets");

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "reader");
        assert_eq!(rows[0].permissions, ["users.list"]);
        assert_eq!(rows[0].targets, Vec::<&str>::new());
        assert_eq!(compare(&requested, &rows, &rows), Comparison::MissingRole);
    }

    /// An omitted successor is a storage failure only when its rule is effective.
    #[test]
    fn an_incomplete_policy_cannot_yield_a_partial_snapshot() {
        let grant = GrantRoles::PERMISSION.key();

        let mut policy = [RolePowers {
            key: "lead",
            permissions: vec![],
            targets: vec!["reader"],
        }];

        assert!(snapshot(&["lead"], &policy, grant).is_some());

        policy[0].permissions.push(grant);

        assert!(snapshot(&["lead"], &policy, grant).is_none());
    }
}
