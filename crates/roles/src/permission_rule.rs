//! Verified selection of grants for a permission requirement.

#![cfg_attr(
    verus_only,
    expect(
        missing_docs,
        reason = "Verus generates undocumented enum accessors during verification"
    )
)]

use vstd::prelude::*;

pub(crate) mod locking;

verus! {

/// A stable permission key declared by the package that authorizes the operation.
///
/// A key names an ability. An account ID alone cannot establish which
/// credential is acting. For a read, use [`Permit::require_in`](crate::Permit::require_in)
/// on the [authenticated actor's permit](crate::ActingUser).
///
/// ```compile_fail,E0599
/// # use laravel::{db::Transaction, str::Ulid};
/// # use roles::ManageRoles;
/// async fn read(tx: &mut Transaction<'_>, id: Ulid) {
///     let _ = ManageRoles::PERMISSION.require_in(tx, id).await;
/// }
/// ```
///
/// For a write, [`Permit::lock_in`](crate::Permit::lock_in) locks the grants
/// that support the action within the credential's scopes.
///
/// ```compile_fail,E0599
/// # use laravel::{db::Transaction, str::Ulid};
/// # use roles::ManageRoles;
/// async fn write(tx: &mut Transaction<'_>, id: Ulid) {
///     let _ = ManageRoles::PERMISSION.lock_in(tx, id).await;
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permission(&'static str);

impl Permission {
    /// Declares a permission using its database key.
    pub const fn new(key: &'static str) -> (permission: Self)
        ensures name(permission) == key@,
    {
        Self(key)
    }

    /// Returns the key used in the database catalog.
    pub const fn key(self) -> (key: &'static str)
        ensures key@ == name(self),
    {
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
pub closed spec fn name(p: Permission) -> Seq<char> { p.0@ }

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

/// A session has no scope limit. A bearer must explicitly name the permission.
pub(crate) fn in_scope(scopes: Option<&[Permission]>, key: Permission) -> (allowed: bool)
    ensures allowed == (scopes.is_none() || names(scopes.unwrap()@).contains(name(key))),
{
    match scopes {
        None => true,
        Some(keys) => contains_key(keys, &key),
    }
}

/// Appending one permission adds exactly its name to the set.
proof fn names_push(keys: Seq<Permission>, key: Permission)
    ensures names(keys.push(key)) == names(keys).insert(name(key)),
{
    assert(key_names(keys.push(key)) =~= key_names(keys).push(name(key)));

    key_names(keys).lemma_push_to_set_commute(name(key));
}

/// Permission names available to this credential in the given account snapshot.
pub(crate) closed spec fn effective_names(account: Seq<Permission>, scopes: Option<&[Permission]>) -> Set<Seq<char>> {
    match scopes {
        None => names(account),
        Some(keys) => names(account).intersect(names(keys@)),
    }
}

/// Restricts the account snapshot to the token's scope. Sessions retain every grant.
#[verifier::loop_isolation(false)]
#[expect(clippy::indexing_slicing, reason = "Verus proves the read and write indices stay in bounds")]
pub(crate) fn restrict_to_scopes(permissions: &mut Vec<Permission>, scopes: Option<&[Permission]>)
    ensures
        names(final(permissions)@) == effective_names(old(permissions)@, scopes),
        scopes.is_none() ==> final(permissions)@ == old(permissions)@,
{
    let Some(scopes) = scopes else { return; };

    let ghost original = permissions@;
    let count = permissions.len();
    let mut kept = 0;

    for read in 0..count
        invariant
            kept <= read <= count == permissions.len() == original.len(),
            forall|j: int| read <= j < count ==> #[trigger] permissions@[j] == original[j],
            names(permissions@.take(kept as int)) == names(original.take(read as int)).intersect(names(scopes@)),
    {
        let key = permissions[read];

        proof {
            assert(original.take(read + 1) =~= original.take(read as int).push(key));
            names_push(original.take(read as int), key);
        }

        if contains_key(scopes, &key) {
            let ghost prefix = permissions@.take(kept as int);
            permissions[kept] = key;

            proof {
                assert(permissions@.take(kept + 1) =~= prefix.push(key));
                names_push(prefix, key);
            }

            kept += 1;
        }
    }

    assert(original.take(original.len() as int) =~= original);
    permissions.truncate(kept);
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

/// Distinct keys of the preferred branch when selection succeeds. Without a snapshot,
/// each disjunction proposes its left branch for the first lock attempt.
pub(crate) closed spec fn preferred_keys(rule: &PermissionRule, held: Option<Set<Seq<char>>>) -> Set<Seq<char>>
    decreases rule,
{
    match rule {
        PermissionRule::Key(key) => set![name(*key)],
        PermissionRule::And(left, right) => preferred_keys(left, held).union(preferred_keys(right, held)),
        PermissionRule::Or(left, right) => {
            if held.is_none() || satisfies(left, held.unwrap()) {
                preferred_keys(left, held)
            } else {
                preferred_keys(right, held)
            }
        },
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
    /// Selects the preferred branch supported by both the account and its credential.
    pub(crate) fn scoped_supporting_keys(
        &self,
        mut grants: Vec<Permission>,
        scopes: Option<&[Permission]>,
    ) -> (out: Option<Vec<Permission>>)
        ensures
            out.is_some() == satisfies(self, effective_names(grants@, scopes)),
            out.is_some() ==> satisfies(self, names(out.unwrap()@)),
            out.is_some() ==> names(out.unwrap()@) == preferred_keys(self, Some(effective_names(grants@, scopes))),
            out.is_some() ==> names(out.unwrap()@).subset_of(effective_names(grants@, scopes)),
    {
        restrict_to_scopes(&mut grants, scopes);

        self.supporting_keys(Some(&grants))
    }

    /// Selects supporting keys, preferring the left branch whenever it qualifies or there is no snapshot.
    pub(crate) fn supporting_keys(&self, held: Option<&[Permission]>) -> (out: Option<Vec<Permission>>)
        ensures
            match held {
                None => out.is_some(),
                Some(keys) => out.is_some() == satisfies(self, names(keys@)),
            },
            out.is_some() ==> satisfies(self, names(out.unwrap()@)),
            out.is_some() ==> names(out.unwrap()@) == preferred_keys(self, match held {
                Some(keys) => Some(names(keys@)),
                None => None,
            }),
            held.is_some() && out.is_some() ==> names(out.unwrap()@).subset_of(names(held.unwrap()@)),
        decreases self,
    {
        match self {
            PermissionRule::Key(key) => {
                if !in_scope(held, *key) {
                    return None;
                }

                let selected = vec![*key];

                assert(key_names(selected@)[0] == name(*key));
                assert(names(selected@) =~= set![name(*key)]);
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
