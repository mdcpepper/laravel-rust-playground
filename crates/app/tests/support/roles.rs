//! Host-defined roles for application tests.

use laravel::db;
use roles::Permission;
use users::User;

/// Creates a role with the specified permissions and assigns it to the account.
pub(crate) async fn assign_role(user: &User, role: &str, permissions: &[Permission]) -> laravel::Result<()> {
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
