//! Composable requirements and permits derived from account roles.

use std::marker::PhantomData;

use laravel::str::Ulid;

use super::{Permission, Role};

/// A condition evaluated against the roles of one authenticated account.
///
/// Custom requirements can be combined with the built-in checks.
///
/// ```
/// use roles::{All, IsStaff, Requirement, Role};
///
/// struct HasOneRole;
///
/// impl Requirement for HasOneRole {
///     fn is_satisfied_by(roles: &[Role]) -> bool {
///         roles.len() == 1
///     }
/// }
///
/// type StaffOnly = All<IsStaff, HasOneRole>;
/// assert!(StaffOnly::is_satisfied_by(&[Role::Staff]));
/// assert!(!StaffOnly::is_satisfied_by(&[Role::Manager]));
/// assert!(!StaffOnly::is_satisfied_by(&[Role::Staff, Role::Manager]));
/// ```
pub trait Requirement {
    /// Returns whether these roles satisfy the condition.
    fn is_satisfied_by(roles: &[Role]) -> bool;
}

/// Requires a role that grants the directory listing permission.
#[derive(Debug)]
pub enum CanListUsers {}

impl Requirement for CanListUsers {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.iter().any(|role| role.grants(Permission::ListUsers))
    }
}

/// Requires explicit staff membership.
#[derive(Debug)]
pub enum IsStaff {}

impl Requirement for IsStaff {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.contains(&Role::Staff)
    }
}

/// Requires the manager role.
#[derive(Debug)]
pub enum IsManager {}

impl Requirement for IsManager {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        roles.contains(&Role::Manager)
    }
}

/// Requires both conditions to hold for the same account. Either condition can itself be an `All`.
#[derive(Debug)]
pub struct All<A, B>(PhantomData<(A, B)>);

impl<A: Requirement, B: Requirement> Requirement for All<A, B> {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        A::is_satisfied_by(roles) && B::is_satisfied_by(roles)
    }
}

/// Proof that the signed-in actor satisfied the complete requirement `R`.
#[derive(Debug)]
pub struct Permit<R> {
    /// The authenticated account whose roles satisfied the requirement.
    pub(super) actor_id: Ulid,

    /// Invariance keeps the proof tied to the exact requirement that issued it.
    requirement: PhantomData<fn(R) -> R>,
}

/// Issues a permit only when the actor's roles satisfy the complete requirement.
///
/// # Errors
///
/// Returns HTTP 403 if the requirement is unsatisfied.
pub fn check_permit<R: Requirement>(actor_id: Ulid, roles: &[Role]) -> laravel::Result<Permit<R>> {
    if R::is_satisfied_by(roles) {
        Ok(Permit {
            actor_id,
            requirement: PhantomData,
        })
    } else {
        Err(laravel::abort(403))
    }
}

/// Only managers may grant roles to another account.
pub type GrantRolePermit = Permit<IsManager>;
