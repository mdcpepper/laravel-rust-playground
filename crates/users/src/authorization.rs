//! Policy selection for the user directory.

use laravel::auth::Authorizable;
use roles::{Permit, Policy, RequestUser};

use crate::{User, UserPolicy};

/// The ability to list user accounts.
#[derive(Debug)]
pub struct ListUsers;

impl Policy for ListUsers {
    type Actor = RequestUser<User>;
    type Input = ();
    type Target = ();

    async fn authorize(actor: &Self::Actor, (): ()) -> laravel::Result<()> {
        actor.authorize(UserPolicy::view_any, ()).await
    }
}

/// Proof that the directory policy allowed this read.
///
/// A directory read never authorizes a role grant.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use roles::{Role, RolesService};
/// # use users::ListUsersPermit;
/// # async fn grant(service: &RolesService, reader: &ListUsersPermit, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
/// service.grant_role(reader, tx, Role::Staff).await?;
/// # Ok(())
/// # }
/// ```
pub type ListUsersPermit = Permit<ListUsers>;
