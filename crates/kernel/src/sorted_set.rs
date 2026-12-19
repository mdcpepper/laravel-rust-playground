//! Verified lexical sets for small collections of borrowed string keys.
//!
//! The set borrows each distinct key once. Lookup compares string contents and
//! returns the original borrow. Insertion and lookup both take linear time.

use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::iter::IteratorSpec;

verus! {

/// A set of borrowed strings in strictly increasing lexical order.
#[derive(Debug)]
pub struct SortedStrSet<'a>(Vec<&'a str>);

impl View for SortedStrSet<'_> {
    type V = Seq<Seq<char>>;

    closed spec fn view(&self) -> Self::V { self.0.deep_view() }
}

#[expect(clippy::derivable_impls, reason = "Callers need the verified empty-set postcondition")]
impl Default for SortedStrSet<'_> {
    fn default() -> (set: Self)
        ensures set@ == Seq::<Seq<char>>::empty(),
    {
        Self(Vec::new())
    }
}

impl Clone for SortedStrSet<'_> {
    fn clone(&self) -> (copy: Self)
        ensures copy@ == self@,
    {
        proof { use_type_invariant(self); }

        Self(self.0.clone())
    }
}

impl<'a> SortedStrSet<'a> {
    /// The representation stays ordered through construction, cloning and insertion.
    #[verifier::type_invariant]
    spec fn well_formed(self) -> bool { ordered(self@) }

    /// Creates a set containing only the given key.
    pub fn singleton(key: &'a str) -> (set: Self)
        ensures set@ == seq![key@],
    {
        Self(vec![key])
    }

    /// Borrows all keys in lexical order.
    pub fn as_slice(&self) -> (keys: &[&'a str])
        ensures keys.deep_view() == self@, ordered(self@),
    {
        proof { use_type_invariant(self); }

        self.0.as_slice()
    }

    /// Looks up the stored reference by string contents.
    #[expect(clippy::indexing_slicing, clippy::needless_range_loop, reason = "The bounded index witnesses membership")]
    pub fn get(&self, key: &str) -> (out: Option<&'a str>)
        ensures
            out.is_some() == self@.contains(key@),
            out.is_some() ==> out.unwrap()@ == key@,
    {
        for i in 0..self.0.len()
            invariant forall|j: int| 0 <= j < i ==> self@[j] != key@,
        {
            if self.0[i] == key {
                assert(self@[i as int] == key@);

                return Some(self.0[i]);
            }
        }

        None
    }

    /// Adds a new key. An equal key leaves the original borrow in place.
    #[expect(clippy::indexing_slicing, reason = "The loop bounds the insertion cursor")]
    #[verifier::loop_isolation(false)]
    pub fn insert(&mut self, key: &'a str) -> (added: bool)
        ensures
            added == !old(self)@.contains(key@),
            !added ==> final(self)@ == old(self)@,
            final(self)@.to_set() == old(self)@.to_set().insert(key@),
            ordered(final(self)@),
    {
        proof { use_type_invariant(&*self); }

        let ghost keys = self@;
        let mut i = 0;

        while i < self.0.len()
            invariant
                i <= keys.len(),
                forall|j: int| #![auto] 0 <= j < i ==> keys[j] != key@ && before(keys[j], key@),
            decreases keys.len() - i,
        {
            let current = self.0[i];

            if current == key {
                assert(keys[i as int] == key@);
                return false;
            }

            if precedes(key, current) {
                break;
            }

            i += 1;
        }

        proof { insertion_preserves_order(keys, i as int, key@); }

        // Keep a valid empty set in place while Vec::insert may unwind.
        let mut updated = Vec::new();

        core::mem::swap(&mut self.0, &mut updated);
        updated.insert(i, key);

        assert(updated.deep_view() =~= keys.insert(i as int, key@));

        *self = Self(updated);

        true
    }

    /// Copies the keys into owned strings in lexical order.
    pub fn to_strings(&self) -> (out: Vec<String>)
        ensures out.deep_view() == self@, ordered(out.deep_view()),
    {
        proof { use_type_invariant(self); }

        let copy = |key: &&str| -> (s: String)
            ensures s@ == key@,
        { (*key).to_owned() };

        let out: Vec<String> = self.0.iter().map(copy).collect();

        assert(out.deep_view() =~= self@);

        out
    }
}

/// Each earlier key is distinct from and lexically precedes every later key.
pub open spec fn ordered(keys: Seq<Seq<char>>) -> bool {
    forall|i: int, j: int| #![trigger keys[i], keys[j]] 0 <= i < j < keys.len() ==>
        keys[i] != keys[j] && before(keys[i], keys[j])
}

/// Compare the first unequal characters, placing a proper prefix first.
pub open spec fn before(a: Seq<char>, b: Seq<char>) -> bool
    decreases a.len(),
{
    b.len() > 0 && (a.len() == 0 || a[0] < b[0]
        || (a[0] == b[0] && before(a.drop_first(), b.drop_first())))
}

/// Discarding equal leading characters preserves both possible orderings.
fn precedes(a: &str, b: &str) -> (less: bool)
    requires a@ != b@,
    ensures if less { before(a@, b@) } else { before(b@, a@) },
{
    let mut left = a.chars();
    let mut right = b.chars();

    loop
        invariant
            left.decrease() is Some,
            left.remaining() != right.remaining(),
            before(a@, b@) == before(left.remaining(), right.remaining()),
            before(b@, a@) == before(right.remaining(), left.remaining()),
        decreases left.decrease()->0,
    {
        let ghost lhs = left.remaining();
        let ghost rhs = right.remaining();

        match (left.next(), right.next()) {
            (Some(x), Some(y)) if x == y => {
                assert(lhs =~= seq![x] + lhs.drop_first());
                assert(rhs =~= seq![y] + rhs.drop_first());
            },
            (Some(x), Some(y)) => return x < y,
            (None, None) => {
                assert(lhs =~= rhs);

                return false;
            },
            (None, Some(_)) => return true,
            (_, None) => return false,
        }
    }
}

/// Order is transitive after stripping any common prefix.
proof fn transitive(a: Seq<char>, b: Seq<char>, c: Seq<char>)
    requires before(a, b), before(b, c),
    ensures before(a, c), a != c,
    decreases a.len(),
{
    if a.len() > 0 && a[0] == b[0] && b[0] == c[0] {
        transitive(a.drop_first(), b.drop_first(), c.drop_first());
    }
}

/// The first remaining key bounds the entire suffix.
proof fn insertion_preserves_order(keys: Seq<Seq<char>>, i: int, key: Seq<char>)
    requires
        ordered(keys), 0 <= i <= keys.len(),
        forall|j: int| #![auto] 0 <= j < i ==> keys[j] != key && before(keys[j], key),
        i < keys.len() ==> key != keys[i] && before(key, keys[i]),
    ensures
        !keys.contains(key),
        ordered(keys.insert(i, key)),
        keys.insert(i, key).to_set() == keys.to_set().insert(key),
{
    keys.insert_ensures(i, key);

    let result = keys.insert(i, key);

    assert forall|j: int| #![auto] i <= j < keys.len() implies key != keys[j] && before(key, keys[j]) by {
        if i < j { transitive(key, keys[i], keys[j]); }
    }

    assert forall|k: int| #![auto] 0 <= k < keys.len() implies result.contains(keys[k]) by {
        if k < i { assert(result[k] == keys[k]); } else { assert(result[k + 1] == keys[k]); }
    }

    assert(result.to_set() =~= keys.to_set().insert(key));
}

} // verus!

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::SortedStrSet;

    /// Check ordering and membership after each change, including proper prefixes and Unicode.
    #[test]
    fn insertion_matches_the_standard_set() {
        let mut set = SortedStrSet::default();
        let mut expected = BTreeSet::new();

        assert_eq!(set.to_strings(), Vec::<String>::new());

        for key in ["é", "abc", "", "ab", "a", "ab", "ā", "e\u{301}", "é", "🦀", ""] {
            assert_eq!(set.insert(key), expected.insert(key));
            assert!(set.as_slice().iter().eq(expected.iter()));
            assert_eq!(set.get(key), Some(key));
        }

        assert_eq!(set.get("ac"), None);
        assert_eq!(set.to_strings(), expected.into_iter().collect::<Vec<_>>());
    }

    /// Distinct allocations compare by contents and a clone can be extended independently.
    #[test]
    fn equal_strings_keep_the_original_borrow() {
        let original = String::from("reports");
        let duplicate = original.clone();
        let set = SortedStrSet::singleton(&original);

        let mut copy = set.clone();

        assert!(!copy.insert(&duplicate));

        assert!(
            copy.get(&duplicate)
                .is_some_and(|key| std::ptr::eq(key, original.as_str()))
        );

        assert!(copy.insert("accounts"));
        assert_eq!(copy.as_slice(), ["accounts", "reports"]);
        assert_eq!(set.as_slice(), ["reports"]);
    }
}
