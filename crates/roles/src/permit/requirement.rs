//! Type-level requirements over the permission keys registered by domain packages.

#[cfg(test)]
mod tests;

use std::marker::PhantomData;

use crate::{Permission, PermissionRule};

/// Declares one catalog key that a policy can use on its own or in a combination.
pub trait PermissionKey {
    /// The permission registered by the package that owns this key.
    const PERMISSION: Permission;
}

/// A permission key or combination that can serve as [`Policy::Requires`](crate::Policy::Requires).
pub trait PermissionRequirement {
    /// The rule evaluated against current account grants within the credential's scopes.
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
/// An alternative branch must fit the original token's scopes even when grants change.
#[derive(Debug)]
pub struct Or<A, B>(PhantomData<(A, B)>);

impl<A: PermissionRequirement, B: PermissionRequirement> PermissionRequirement for Or<A, B> {
    const RULE: PermissionRule = PermissionRule::Or(&A::RULE, &B::RULE);
}
