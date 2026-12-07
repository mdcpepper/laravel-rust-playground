//! The role catalog and transactional changes to definitions, permission mappings and grant rules.

use laravel::{db::Transaction, validation::Sometimes};
use sqlx::Postgres;

use super::permissions;
use crate::{
    EditRole, ManageRoles, PermissionCatalog, Permit, RoleKey,
    data::{RoleChanges, RoleDefinition},
};

/// Reads the full configured policy of every role.
///
/// # Errors
///
/// Returns a storage error if the catalog cannot be read.
pub(super) async fn list(tx: &mut Transaction<'_, Postgres>) -> laravel::Result<Vec<RoleDefinition>> {
    Ok(
        sqlx::query_file_as!(RoleDefinition, "database/queries/role_definitions.sql", None::<&str>)
            .fetch_all(&mut *tx.native().await?)
            .await?,
    )
}

/// Locks the actor's `roles.manage` grant before reporting input errors or inserting the role.
///
/// # Errors
///
/// Returns 403 for lost authority, a field error or a storage error.
pub(super) async fn create_with_permit(
    tx: &mut Transaction<'_, Postgres>,
    permit: &Permit<ManageRoles>,
    role: laravel::Result<RoleDefinition>,
) -> laravel::Result<RoleDefinition> {
    permissions::lock_permit(tx, permit).await?;

    create(tx, role?).await
}

/// Inserts an unassigned role with its permissions and grant rules.
///
/// # Errors
///
/// Returns field errors for invalid values or a duplicate key, or a storage error.
pub(super) async fn create(
    tx: &mut Transaction<'_, Postgres>,
    mut role: RoleDefinition,
) -> laravel::Result<RoleDefinition> {
    if !role.key.is_valid() {
        laravel::validation::invalid!(key => "Use 1–255 ASCII letters, digits, dots, hyphens or underscores. Start with a letter or digit.");
    }

    RoleDefinition::validate_name(&role.name)?;

    role.permissions = laravel::config()
        .section::<PermissionCatalog>()
        .select(role.permissions)?;

    role.grantable_roles.sort_unstable();
    role.grantable_roles.dedup();

    let inserted = sqlx::query_file!("database/queries/create_role.sql", role.key.as_str(), &role.name)
        .execute(&mut *tx.native().await?)
        .await?;

    if inserted.rows_affected() == 0 {
        laravel::validation::invalid!(key => "This role key is already in use.");
    }

    set_permissions(tx, &role.key, &role.permissions).await?;
    set_grant_rules(tx, &role.key, &role.grantable_roles).await?;

    Ok(role)
}

/// Locks the definition before the actor's `roles.manage` grant because the edit may remove that very grant.
///
/// # Errors
///
/// Returns 403 for lost authority or 404 for an unknown role before reporting field errors.
/// A storage error aborts the edit.
pub(super) async fn edit(
    tx: &mut Transaction<'_, Postgres>,
    permit: &Permit<EditRole>,
    changes: laravel::Result<RoleChanges>,
) -> laravel::Result<RoleDefinition> {
    let approved = permit.target()?;
    let key = &approved.role;

    let target = sqlx::query_file_scalar!("database/queries/lock_role.sql", key.as_str())
        .fetch_optional(&mut *tx.native().await?)
        .await?;

    permissions::lock_permit(tx, permit).await?;

    if target.is_none() {
        return Err(laravel::abort(404));
    }

    let mut changes = changes?;

    if let Sometimes::Present(name) = &changes.name {
        RoleDefinition::validate_name(name)?;
    }

    if let Sometimes::Present(keys) = changes.permissions {
        changes.permissions = Sometimes::Present(laravel::config().section::<PermissionCatalog>().select(keys)?);
    }

    if let Some(name) = changes.name.present() {
        sqlx::query_file!("database/queries/rename_role.sql", key.as_str(), name)
            .execute(&mut *tx.native().await?)
            .await?;
    }

    if let Some(permissions) = changes.permissions.present() {
        set_permissions(tx, key, permissions).await?;
    }

    if let Some(targets) = changes.grantable_roles.present() {
        set_grant_rules(tx, key, targets).await?;
    }

    Ok(
        sqlx::query_file_as!(RoleDefinition, "database/queries/role_definitions.sql", key.as_str())
            .fetch_one(&mut *tx.native().await?)
            .await?,
    )
}

/// Replaces a role's selection, retaining unchanged mappings that may support concurrent writes.
///
/// # Errors
///
/// Returns a database error if any selection cannot be persisted.
async fn set_permissions(
    tx: &mut Transaction<'_, Postgres>,
    key: &RoleKey,
    permissions: &[String],
) -> laravel::Result<()> {
    sqlx::query_file!("database/queries/set_role_permissions.sql", key.as_str(), permissions)
        .execute(&mut *tx.native().await?)
        .await?;

    Ok(())
}

/// Replaces a source role’s direct targets, preserving unchanged rules and their locks.
///
/// # Errors
///
/// Returns a field error for an invalid target. Unexpected database errors propagate.
async fn set_grant_rules(
    tx: &mut Transaction<'_, Postgres>,
    source: &RoleKey,
    targets: &[RoleKey],
) -> laravel::Result<()> {
    if targets.iter().any(|key| !key.is_valid()) {
        laravel::validation::invalid!(grantable_roles => "Select valid role keys.");
    }

    let result = sqlx::query_file!("database/queries/set_grant_rules.sql", source.as_str(), targets as _)
        .execute(&mut *tx.native().await?)
        .await;

    match result {
        Err(sqlx::Error::Database(error)) if error.constraint() == Some("role_grant_rules_target_fkey") => {
            laravel::validation::invalid!(grantable_roles => "A selected role does not exist.");
        }
        Ok(_) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
