//! Host-defined roles for application tests.

use crate::accounts::Account;
use laravel::db;
use roles::Permission;

/// Creates a role with the specified permissions and assigns it to the account.
///
/// # Errors
///
/// Returns a database error if a role, permission mapping or assignment cannot be inserted.
pub(crate) async fn assign_role(user: &Account, role: &str, permissions: &[Permission]) -> laravel::Result<()> {
    db::table("roles").insert(db::values! { key: role, name: role }).await?;

    for permission in permissions {
        db::table("role_permissions")
            .insert(db::values! { role: role, permission: permission.key() })
            .await?;
    }

    db::table("user_roles")
        .insert(db::values! { user_id: user.id, role: role })
        .await?;

    Ok(())
}
