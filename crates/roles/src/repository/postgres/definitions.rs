//! The role catalog and transactional changes to definitions, permission mappings and grant rules.

use kernel::database::postgres_transaction;
use laravel::{db::Transaction, validation::Sometimes};

use crate::{
    EditRole, PermissionCatalog, Permit, RoleKey,
    data::{RoleChanges, RoleDefinition},
};

use super::permissions;

/// Reads the full configured policy of every role.
///
/// # Errors
///
/// Returns a storage error if the catalog cannot be read.
pub(super) async fn list(tx: &mut Transaction<'_>) -> laravel::Result<Vec<RoleDefinition>> {
    kernel::query_file!(
        tx,
        "database/queries/role_definitions.sql",
        None::<&str>;
        select_as RoleDefinition {
            key, name, permissions, grantable_roles,
        }
    )
    .await
}

/// Inserts an unassigned role with its permissions and grant rules.
///
/// # Errors
///
/// Returns field errors for invalid values or a duplicate key, or a storage error.
pub(super) async fn create(tx: &mut Transaction<'_>, mut role: RoleDefinition) -> laravel::Result<RoleDefinition> {
    if !role.key.is_valid() {
        laravel::validation::invalid!(key => "Use 1–255 ASCII letters, digits, dots, hyphens or underscores. Start with a letter or digit.");
    }

    RoleDefinition::validate_name(&role.name)?;

    role.permissions = laravel::config()
        .section::<PermissionCatalog>()
        .select("permissions", role.permissions)?;

    role.grantable_roles.sort_unstable();
    role.grantable_roles.dedup();

    let inserted = kernel::query_file!(tx, "database/queries/create_role.sql", role.key.as_str(), &role.name).await?;

    if inserted.rows_affected() == 0 {
        laravel::validation::invalid!(key => "This role key is already in use.");
    }

    set_permissions(tx, &role.key, &role.permissions).await?;
    set_grant_rules(tx, &role.key, &role.grantable_roles).await?;

    Ok(role)
}

/// Role definition and transaction holding its row and the actor's management grant.
#[derive(Debug)]
pub struct LockedRoleEdit<'tx, 'conn, 'request> {
    /// Transaction holding both locks.
    tx: &'tx mut Transaction<'conn>,

    /// Role key from the request permit.
    key: &'request RoleKey,
}

impl<'tx, 'conn, 'request> LockedRoleEdit<'tx, 'conn, 'request> {
    /// Locks the definition before the grant because the edit can remove its own grant.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, 404 for an unknown role, or a storage error.
    pub(crate) async fn lock(
        tx: &'tx mut Transaction<'conn>,
        permit: &'request Permit<EditRole>,
    ) -> laravel::Result<Self> {
        let tx = postgres_transaction(tx)?;
        let key = &permit.target()?.role;

        let target = kernel::query_file!(tx, "database/queries/lock_role.sql", key.as_str(); scalar<String>).await?;

        permissions::lock_permit(tx, permit).await?;

        if target.is_none() {
            return Err(laravel::abort(404));
        }

        Ok(Self { tx, key })
    }

    /// Applies the supplied changes to the locked role.
    ///
    /// # Errors
    ///
    /// Returns a field error or a storage error.
    pub(super) async fn apply(self, changes: laravel::Result<RoleChanges>) -> laravel::Result<RoleDefinition> {
        let Self { tx, key } = self;
        let mut changes = changes?;

        if let Sometimes::Present(name) = &changes.name {
            RoleDefinition::validate_name(name)?;
        }

        if let Sometimes::Present(keys) = changes.permissions {
            changes.permissions = Sometimes::Present(
                laravel::config()
                    .section::<PermissionCatalog>()
                    .select("permissions", keys)?,
            );
        }

        if let Some(name) = changes.name.present() {
            kernel::query_file!(tx, "database/queries/rename_role.sql", key.as_str(), name).await?;
        }

        if let Some(permissions) = changes.permissions.present() {
            set_permissions(tx, key, permissions).await?;
        }

        if let Some(targets) = changes.grantable_roles.present() {
            set_grant_rules(tx, key, targets).await?;
        }

        kernel::query_file!(
            tx,
            "database/queries/role_definitions.sql",
            key.as_str();
            select_one_as RoleDefinition {
                key, name, permissions, grantable_roles,
            }
        )
        .await?
        .ok_or_else(|| laravel::Error::msg("Expected the locked role definition"))
    }
}

/// Replaces a role's selection, retaining unchanged mappings that may support concurrent writes.
///
/// # Errors
///
/// Returns a database error if any selection cannot be persisted.
async fn set_permissions(tx: &mut Transaction<'_>, key: &RoleKey, permissions: &[String]) -> laravel::Result<()> {
    kernel::query_file!(
        tx,
        "database/queries/set_role_permissions.sql",
        key.as_str(),
        laravel::db::Json(permissions)
    )
    .await?;

    Ok(())
}

/// Replaces a source role’s direct targets, preserving unchanged rules and their locks.
///
/// # Errors
///
/// Returns a field error for an invalid target. Unexpected database errors propagate.
async fn set_grant_rules(tx: &mut Transaction<'_>, source: &RoleKey, targets: &[RoleKey]) -> laravel::Result<()> {
    if targets.iter().any(|key| !key.is_valid()) {
        laravel::validation::invalid!(grantable_roles => "Select valid role keys.");
    }

    let result = kernel::query_file!(
        tx,
        "database/queries/set_grant_rules.sql",
        source.as_str(),
        laravel::db::Json(targets)
    )
    .await;

    match result {
        Err(error) if kernel::database::constraint(&error) == Some("role_grant_rules_target_fkey") => {
            laravel::validation::invalid!(grantable_roles => "A selected role does not exist.");
        }
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}
