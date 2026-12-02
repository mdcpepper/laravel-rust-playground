//! Composing role requirements and checking them against an account's assignments.

use std::marker::PhantomData;

use laravel::auth::Authorizable;

use crate::{AccountRoles, Policy, Role};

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

/// Requires both conditions for the same actor, optionally with a recipient.
#[derive(Debug)]
pub struct All<A, B>(PhantomData<(A, B)>);

impl<A: Requirement, B: Requirement> Requirement for All<A, B> {
    fn is_satisfied_by(roles: &[Role]) -> bool {
        A::is_satisfied_by(roles) && B::is_satisfied_by(roles)
    }
}

impl<R: Requirement + Send + Sync + 'static> Policy for R {
    type Actor = AccountRoles;
    type Input = ();
    type Target = ();

    async fn authorize(actor: &AccountRoles, (): ()) -> laravel::Result<()> {
        actor
            .authorize(|account: &AccountRoles| R::is_satisfied_by(&account.roles), ())
            .await
    }
}
