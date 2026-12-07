//! Type-level requirements over the permission keys registered by domain packages.

#[cfg(test)]
mod tests;

use std::{borrow::Cow, marker::PhantomData, slice};

use crate::Permission;

/// Declares one catalog key that a policy can use on its own or in a combination.
pub trait PermissionKey {
    /// The permission registered by the package that owns this key.
    const PERMISSION: Permission;
}

/// A permission key or combination that can serve as [`Policy::Requires`](crate::Policy::Requires).
pub trait PermissionRequirement {
    /// The rule evaluated against the authenticated account's grants.
    const RULE: PermissionRule;
}

impl<K: PermissionKey> PermissionRequirement for K {
    const RULE: PermissionRule = PermissionRule::Key(K::PERMISSION);
}

/// Requires grants satisfying both operands. Different assigned roles can supply each side.
#[derive(Debug)]
pub struct And<A, B>(PhantomData<(A, B)>);

impl<A: PermissionRequirement, B: PermissionRequirement> PermissionRequirement for And<A, B> {
    const RULE: PermissionRule = PermissionRule::And(&A::RULE, &B::RULE);
}

/// Requires a grant combination satisfying either operand, preferring the left when both qualify.
#[derive(Debug)]
pub struct Or<A, B>(PhantomData<(A, B)>);

impl<A: PermissionRequirement, B: PermissionRequirement> PermissionRequirement for Or<A, B> {
    const RULE: PermissionRule = PermissionRule::Or(&A::RULE, &B::RULE);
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

impl PermissionRule {
    /// Selects a satisfying branch. Before the lock query supplies a snapshot, try the preferred branch.
    pub(crate) fn supporting_keys(&self, held: Option<&[Permission]>) -> Option<Cow<'_, [Permission]>> {
        match self {
            Self::Key(key) => held
                .is_none_or(|held| held.contains(key))
                .then(|| Cow::Borrowed(slice::from_ref(key))),
            Self::And(left, right) => {
                let mut keys = left.supporting_keys(held)?;

                keys.to_mut().extend_from_slice(&right.supporting_keys(held)?);

                Some(keys)
            }
            Self::Or(left, right) => left.supporting_keys(held).or_else(|| right.supporting_keys(held)),
        }
    }
}
