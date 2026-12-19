//! Direct grants from the actor's assignments, the roles holding `roles.grant`
//! and the explicit source-target rules. A locked subset of these facts suffices
//! when it contains a witness for each target. No ordering or uniqueness is required.

#![expect(
    clippy::needless_range_loop,
    clippy::indexing_slicing,
    reason = "Verus proves the bounds and uses indices as witnesses"
)]

use vstd::{hash_set::StringHashSet, prelude::*};

verus! {

/// Evidence for a single actor from the last completed lock attempt.
#[derive(Debug)]
pub(crate) struct GrantPaths {
    /// Roles assigned to the actor.
    pub(crate) assigned: Vec<String>,

    /// Roles whose grant permission is locked.
    pub(crate) grantors: Vec<String>,

    /// Explicit rules locked for those sources.
    pub(crate) rules: Vec<(String, String)>,
}

impl GrantPaths {
    /// Every requested key has its own direct witness.
    pub(crate) closed spec fn supports(&self, requested: Seq<&str>) -> bool {
        forall|i: int| #![auto] 0 <= i < requested.len() ==>
            direct(self.assigned@, self.grantors@, self.rules@, requested[i]@)
    }

    /// Checks all requested keys against this attempt alone.
    pub(crate) fn covers(&self, requested: &[&str]) -> (ok: bool)
        ensures ok == self.supports(requested@),
    {
        covers(requested, &self.assigned, &self.grantors, &self.rules)
    }
}

/// Membership by stable role key.
spec fn member(roles: Seq<String>, key: Seq<char>) -> bool {
    exists|i: int| #![auto] 0 <= i < roles.len() && roles[i]@ == key
}

/// A single explicit rule must start at an assigned role with grant permission.
/// Reaching the target through another rule cannot supply this witness.
pub(crate) closed spec fn direct(
    assigned: Seq<String>,
    grantors: Seq<String>,
    rules: Seq<(String, String)>,
    target: Seq<char>,
) -> bool {
    exists|i: int| #![auto] {
        &&& 0 <= i < rules.len()
        &&& rules[i].1@ == target
        &&& member(assigned, rules[i].0@)
        &&& member(grantors, rules[i].0@)
    }
}

/// Checks the entire request against the facts locked in one attempt.
/// Each target may use a different source.
#[verifier::loop_isolation(false)]
fn covers(
    requested: &[&str],
    assigned: &[String],
    grantors: &[String],
    rules: &[(String, String)],
) -> (allowed: bool)
    ensures allowed == (forall|i: int| #![auto] 0 <= i < requested.len() ==>
        direct(assigned@, grantors@, rules@, requested@[i]@)),
{
    let held = index(assigned);
    let permitted = index(grantors);
    let mut targets = StringHashSet::new();

    for i in 0..rules.len()
        invariant
            targets.well_formed(),
            forall|key: Seq<char>| #[trigger] targets@.contains(key) <==> exists|j: int| #![auto] {
                &&& 0 <= j < i
                &&& rules@[j].1@ == key
                &&& member(assigned@, rules@[j].0@)
                &&& member(grantors@, rules@[j].0@)
            },
    {
        let (source, target) = &rules[i];

        if held.contains(source.as_str()) && permitted.contains(source.as_str()) {
            targets.insert(target.clone());
        }
    }

    for i in 0..requested.len()
        invariant forall|j: int| #![auto] 0 <= j < i ==> direct(assigned@, grantors@, rules@, requested@[j]@),
    {
        if !targets.contains(requested[i]) {
            return false;
        }
    }

    true
}

/// Indexes the assignments or permission holders without changing membership.
fn index(roles: &[String]) -> (keys: StringHashSet)
    ensures
        keys.well_formed(),
        forall|key: Seq<char>| #[trigger] keys@.contains(key) <==> member(roles@, key),
{
    let mut keys = StringHashSet::new();

    for i in 0..roles.len()
        invariant
            keys.well_formed(),
            forall|key: Seq<char>| keys@.contains(key) <==> exists|j: int| #![auto] 0 <= j < i && roles@[j]@ == key,
    {
        keys.insert(roles[i].clone());
    }

    keys
}

} // verus!

#[cfg(test)]
mod tests {
    use super::covers;

    /// The rule holder lacks permission and the intermediate grantor is unassigned.
    #[test]
    fn neither_split_authority_nor_a_transitive_path_supplies_a_direct_grant() {
        let assigned = ["agents".into(), "trainees".into()];
        let grantors = ["agents".into(), "leads".into()];

        let rules = [
            ("agents".into(), "leads".into()),
            ("leads".into(), "readers".into()),
            ("trainees".into(), "readers".into()),
        ];

        assert!(covers(&["leads"], &assigned, &grantors, &rules));
        assert!(!covers(&["readers"], &assigned, &grantors, &rules));
        assert!(!covers(&["leads", "readers"], &assigned, &grantors, &rules));
    }

    /// Additional rules for one target cannot make up for a missing target.
    #[test]
    fn distinct_sources_can_cover_overlapping_requests() {
        let assigned = ["west".into(), "east".into()];
        let grantors = ["east".into(), "west".into()];

        let rules = [
            ("east".into(), "readers".into()),
            ("west".into(), "readers".into()),
            ("west".into(), "editors".into()),
            ("east".into(), "east".into()),
        ];

        assert!(covers(&[], &[], &[], &[]));

        assert!(covers(
            &["readers", "east", "editors", "east"],
            &assigned,
            &grantors,
            &rules
        ));

        assert!(!covers(&["readers", "auditors"], &assigned, &grantors, &rules));
    }
}
