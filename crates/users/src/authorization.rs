//! Authorization requirements for the user directory.

use roles::{All, CanListUsers, IsStaff, Permit};

/// Listing accounts requires staff membership and directory listing permission.
pub type ListUsers = All<IsStaff, CanListUsers>;

/// Proof that one account satisfies the directory requirements.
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
