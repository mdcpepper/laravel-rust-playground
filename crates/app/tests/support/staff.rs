//! Staff creation fixtures.

use laravel::db;

use users::User;

/// An account with just the application's manager role.
pub(super) async fn manager() -> laravel::Result<User> {
    let user = User::factory().create().await?;

    db::table("user_roles")
        .insert(db::values! {user_id: user.id, role: "manager"})
        .await?;

    Ok(user)
}
