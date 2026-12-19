//! Decisions between PostgreSQL lock attempts.
//!
//! Each pending request carries the original rule and scopes. Its keys alone
//! suffice for that rule and fit those scopes. Selection establishes this
//! invariant and a miss can only end in denial or reestablish it for the next
//! request. Thus any finite number of misses leaves the same obligation on
//! the final lock. Continuous changes to assignments need not make progress.

use vstd::prelude::*;

use kernel::sorted_set::SortedStrSet;

use super::{Permission, PermissionRule};
#[cfg(verus_only)]
use super::{effective_names, names, names_push, preferred_keys, satisfies};

verus! {

/// Parameters for the single-key and compound PostgreSQL statements.
#[derive(Debug)]
pub(crate) enum LockKeys {
    /// A rule consisting of one permission.
    One(&'static str),

    /// One entry per distinct key, even when a conjunction repeats a key.
    Branch(SortedStrSet<'static>),
}

impl LockKeys {
    /// The exact set of permission names sent to storage.
    spec fn requested(&self) -> Set<Seq<char>> {
        match self {
            Self::One(key) => set![key@],
            Self::Branch(keys) => keys@.to_set(),
        }
    }
}

/// One attempt to lock a complete branch for the original credential.
#[derive(Debug)]
pub(crate) struct LockRequest<'a> {
    /// Requirement from the permit.
    rule: PermissionRule,

    /// A session has no limit. An empty token scope permits no branch.
    scopes: Option<&'a [Permission]>,

    /// The branch whose locks the next result must confirm.
    keys: LockKeys,
}

/// Evidence returned by the statement for this request.
#[derive(Debug)]
pub(crate) struct LockResult {
    /// PostgreSQL locked every requested key for the actor in this transaction.
    pub(crate) locked: bool,

    /// Account snapshot used only to choose the next attempt on a miss.
    pub(crate) permissions: Vec<Permission>,
}

/// The only successful decision requires a confirmed lock.
#[derive(Debug)]
pub(crate) enum Decision<'a> {
    /// Proceed in the transaction holding the locks.
    Granted,

    /// No eligible branch remains.
    Denied,

    /// Ask PostgreSQL to lock this branch.
    Lock(LockRequest<'a>),
}

/// The first attempt is bounded by the credential alone. Subsequent attempts
/// also require evidence of the grants in the latest account snapshot.
pub(crate) closed spec fn available(
    scopes: Option<&[Permission]>,
    snapshot: Option<Vec<Permission>>,
) -> Option<Set<Seq<char>>> {
    match snapshot {
        Some(grants) => Some(effective_names(grants@, scopes)),
        None => match scopes {
            Some(keys) => Some(names(keys@)),
            None => None,
        },
    }
}

impl<'a> Decision<'a> {
    /// Selection never authorizes a write, even if the snapshot satisfies the rule.
    pub(crate) closed spec fn selection(
        self,
        rule: PermissionRule,
        scopes: Option<&[Permission]>,
        held: Option<Set<Seq<char>>>,
    ) -> bool {
        let eligible = held.is_none() || satisfies(&rule, held.unwrap());

        match self {
            Self::Granted => false,
            Self::Denied => !eligible,
            Self::Lock(request) => {
                &&& eligible
                &&& request.rule == rule
                &&& request.scopes == scopes
                &&& request.keys.requested() == preferred_keys(&rule, held)
                &&& held.is_some() ==> request.keys.requested().subset_of(held.unwrap())
                &&& (request.keys is One) == (rule is Key)
            },
        }
    }

    /// Propose a lock from the original scopes or refresh it after a miss.
    pub(crate) fn select(
        rule: PermissionRule,
        scopes: Option<&'a [Permission]>,
        snapshot: Option<Vec<Permission>>,
    ) -> (decision: Self)
        ensures decision.selection(rule, scopes, available(scopes, snapshot)),
    {
        let branch = match snapshot {
            Some(grants) => rule.scoped_supporting_keys(grants, scopes),
            None => rule.supporting_keys(scopes),
        };

        let Some(branch) = branch else { return Self::Denied; };

        let keys = match rule {
            PermissionRule::Key(key) => LockKeys::One(key.key()),
            _ => LockKeys::Branch(distinct_keys(&branch)),
        };

        proof { no_empty_branch(&rule); }

        Self::Lock(LockRequest { rule, scopes, keys })
    }
}

impl<'a> LockRequest<'a> {
    /// Every request, including every retry, can authorize the write if locked in full.
    #[verifier::type_invariant]
    spec fn valid(self) -> bool {
        let keys = self.keys.requested();

        &&& !keys.is_empty()
        &&& satisfies(&self.rule, keys)
        &&& self.scopes.is_some() ==> keys.subset_of(names(self.scopes.unwrap()@))
    }

    /// The statement parameters covered by the invariant.
    pub(crate) closed spec fn parameters(self) -> LockKeys { self.keys }

    /// Borrows the parameters for this attempt.
    pub(crate) fn keys(&self) -> (keys: &LockKeys)
        ensures *keys == self.parameters(),
    {
        &self.keys
    }

    /// A miss must select again under the same rule and credential.
    pub(crate) closed spec fn transition<E>(
        self,
        result: Result<LockResult, E>,
        out: Result<Decision<'a>, E>,
    ) -> bool {
        match result {
            Err(error) => out == Err(error),
            Ok(row) => {
                let decision = out->Ok_0;

                &&& out.is_ok()
                &&& (decision is Granted) == row.locked
                &&& row.locked ==> self.valid()
                &&& !row.locked ==> decision.selection(
                    self.rule, self.scopes, Some(effective_names(row.permissions@, self.scopes)),
                )
            },
        }
    }

    /// Consume the result of exactly this attempt. No previous miss contributes
    /// keys to a later success.
    ///
    /// # Errors
    ///
    /// Forwards the original storage or decoding error unchanged.
    pub(crate) fn decide<E>(self, result: Result<LockResult, E>) -> (out: Result<Decision<'a>, E>)
        ensures self.transition(result, out),
    {
        proof { use_type_invariant(&self); }

        let row = result?;

        if row.locked {
            Ok(Decision::Granted)
        } else {
            Ok(Decision::select(self.rule, self.scopes, Some(row.permissions)))
        }
    }
}

/// Compose the postcondition of `decide` over any finite run ending in success.
/// Only the last request's keys count, even if earlier attempts locked some rows.
proof fn granted_after_retries<'a, E>(
    attempts: Seq<(LockRequest<'a>, Result<LockResult, E>)>,
    start: int,
)
    requires
        0 <= start < attempts.len(),
        forall|i: int| start <= i < attempts.len() - 1 ==> {
            let (request, result) = #[trigger] attempts[i];
            request.transition(result, Ok(Decision::Lock(attempts[i + 1].0)))
        },
        attempts.last().0.transition(attempts.last().1, Ok(Decision::Granted)),
    ensures
        attempts.last().1.is_ok(),
        attempts.last().1->Ok_0.locked,
        ({
            let original = attempts[start].0;
            let locked = attempts.last().0.keys.requested();
            &&& !locked.is_empty()
            &&& satisfies(&original.rule, locked)
            &&& original.scopes.is_some() ==> locked.subset_of(names(original.scopes.unwrap()@))
        }),
    decreases attempts.len() - start,
{
    if start + 1 < attempts.len() {
        granted_after_retries(attempts, start + 1);
    }
}

/// No rule built from keys, conjunctions and alternatives admits an empty lock.
proof fn no_empty_branch(rule: &PermissionRule)
    ensures !satisfies(rule, Set::empty()),
    decreases rule,
{
    match rule {
        PermissionRule::Key(_) => {},
        PermissionRule::And(left, _) => no_empty_branch(left),
        PermissionRule::Or(left, right) => {
            no_empty_branch(left);
            no_empty_branch(right);
        },
    }
}

/// PostgreSQL counts the requested keys, so each name must occur exactly once.
#[expect(clippy::needless_range_loop, clippy::indexing_slicing, reason = "The bounded index tracks the selected prefix")]
#[verifier::loop_isolation(false)]
fn distinct_keys(branch: &[Permission]) -> (keys: SortedStrSet<'static>)
    ensures keys@.to_set() == names(branch@), kernel::sorted_set::ordered(keys@),
{
    broadcast use {Seq::lemma_take_succ_push, Seq::lemma_take_len};

    let mut keys = SortedStrSet::default();

    for i in 0..branch.len()
        invariant
            keys@.to_set() == names(branch@.take(i as int)),
            kernel::sorted_set::ordered(keys@),
    {
        proof { names_push(branch@.take(i as int), branch@[i as int]); }

        keys.insert(branch[i].key());
    }

    keys
}

} // verus!
