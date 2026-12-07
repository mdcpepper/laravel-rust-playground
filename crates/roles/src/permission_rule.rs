//! Verified selection of grants for a permission requirement.

#![cfg_attr(
    verus_only,
    expect(
        missing_docs,
        reason = "Verus generates undocumented enum accessors during verification"
    )
)]

use vstd::prelude::*;

verus! {

/// A stable permission key declared by the package that authorizes the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permission(&'static str);

impl Permission {
    /// Declares a permission using its database key.
    pub const fn new(key: &'static str) -> Self {
        Self(key)
    }

    /// Returns the key used in the database catalog.
    pub const fn key(self) -> &'static str {
        self.0
    }
}

/// The permission expression shared by request authorization and transaction checks.
#[derive(Clone, Copy, Debug)]
pub enum PermissionRule {
    /// One registered permission key.
    Key(Permission),

    /// Both requirements must hold.
    And(&'static Self, &'static Self),

    /// Either requirement may hold.
    Or(&'static Self, &'static Self),
}

/// String contents identify a permission across declarations and database snapshots.
spec fn name(p: Permission) -> Seq<char> { p.0@ }

/// Permission names in snapshot order.
spec fn key_names(keys: Seq<Permission>) -> Seq<Seq<char>> { keys.map_values(|p| name(p)) }

/// Distinct permission names in a snapshot or selected branch.
pub(crate) closed spec fn names(keys: Seq<Permission>) -> Set<Seq<char>> { key_names(keys).to_set() }

/// Tests snapshot membership using the catalog key's string equality.
#[expect(clippy::needless_range_loop, clippy::indexing_slicing, reason = "Verus uses the bounded index as the witness for membership")]
fn contains_key(keys: &[Permission], key: &Permission) -> (found: bool)
    ensures found == names(keys@).contains(name(*key)),
{
    for i in 0..keys.len()
        invariant forall|j: int| #![auto] 0 <= j < i ==> keys@[j].0@ != key.0@,
    {
        if keys[i].0 == key.0 {
            assert(key_names(keys@)[i as int] == name(*key));

            return true;
        }
    }

    false
}

/// Evaluates the rule independently of branch selection.
pub(crate) closed spec fn satisfies(rule: &PermissionRule, held: Set<Seq<char>>) -> bool
    decreases rule,
{
    match rule {
        PermissionRule::Key(key) => held.contains(key.0@),
        PermissionRule::And(left, right) => satisfies(left, held) && satisfies(right, held),
        PermissionRule::Or(left, right) => satisfies(left, held) || satisfies(right, held),
    }
}

/// Adding permissions preserves satisfaction of a positive rule.
proof fn monotone(rule: &PermissionRule, smaller: Set<Seq<char>>, larger: Set<Seq<char>>)
    requires smaller.subset_of(larger), satisfies(rule, smaller),
    ensures satisfies(rule, larger),
    decreases rule,
{
    match rule {
        PermissionRule::Key(_) => {},
        PermissionRule::And(left, right) => {
            monotone(left, smaller, larger);
            monotone(right, smaller, larger);
        },
        PermissionRule::Or(left, right) => {
            if satisfies(left, smaller) {
                monotone(left, smaller, larger);
            } else {
                monotone(right, smaller, larger);
            }
        },
    }
}

impl PermissionRule {
    /// Selects supporting keys, preferring the left branch in the absence of a snapshot.
    pub(crate) fn supporting_keys(&self, held: Option<&[Permission]>) -> (out: Option<Vec<Permission>>)
        ensures
            match held {
                None => out.is_some(),
                Some(keys) => out.is_some() == satisfies(self, names(keys@)),
            },
            out.is_some() ==> satisfies(self, names(out.unwrap()@)),
            held.is_some() && out.is_some() ==> names(out.unwrap()@).subset_of(names(held.unwrap()@)),
        decreases self,
    {
        match self {
            PermissionRule::Key(key) => {
                if matches!(held, Some(keys) if !contains_key(keys, key)) {
                    return None;
                }

                let selected = vec![*key];

                assert(key_names(selected@)[0] == name(*key));
                assert(satisfies(self, names(selected@)));

                Some(selected)
            },
            PermissionRule::And(left, right) => {
                let mut first = left.supporting_keys(held)?;
                let mut second = right.supporting_keys(held)?;

                proof {
                    let a = names(first@);
                    let b = names(second@);

                    assert(key_names(first@ + second@) =~= key_names(first@) + key_names(second@));

                    vstd::seq_lib::seq_to_set_distributes_over_add(key_names(first@), key_names(second@));

                    monotone(left, a, a.union(b));
                    monotone(right, b, a.union(b));
                }

                first.append(&mut second);

                assert(satisfies(self, names(first@)));

                Some(first)
            },
            PermissionRule::Or(left, right) => {
                if let Some(keys) = left.supporting_keys(held) {
                    assert(satisfies(self, names(keys@)));

                    Some(keys)
                } else {
                    let selected = right.supporting_keys(held);

                    assert(selected.is_some() ==> satisfies(self, names(selected.unwrap()@)));

                    selected
                }
            },
        }
    }
}

} // verus!
