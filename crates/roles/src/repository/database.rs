//! Checked PostgreSQL queries for account role assignments.

use kernel::database::postgres_transaction;
use laravel::{db::AnyTransaction, str::Ulid};

use super::RolesRepository;
use crate::{GrantRoles, Permission, Permit, RoleGrantData, RoleKey, UserPermissions};

/// Reads and writes account role assignments in PostgreSQL.
#[derive(Debug)]
pub(super) struct DatabaseRolesRepository;

impl RolesRepository for DatabaseRolesRepository {
    async fn permissions(&self, tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Permission>> {
        let tx = postgres_transaction(tx)?;

        let keys = sqlx::query_file_scalar!("database/queries/account_permissions.sql", user_id.to_string())
            .fetch_all(&mut *tx.native().await?)
            .await?;

        keys.iter()
            .map(|key| {
                Permission::from_key(key).ok_or_else(|| laravel::Error::msg("Unknown permission in role catalog"))
            })
            .collect()
    }

    async fn grant_permissions(&self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<UserPermissions> {
        loop {
            let pg = postgres_transaction(tx)?;
            let grant = sqlx::query_file_scalar!(
                "database/queries/lock_permission.sql",
                actor_id.to_string(),
                Permission::GrantRoles.key()
            )
            .fetch_optional(&mut *pg.native().await?)
            .await?;
            let actor = UserPermissions {
                id: actor_id,
                permissions: self.permissions(tx, actor_id).await?,
            };
            // A concurrent transfer can move roles.grant to another assignment before we lock it.
            if grant.is_some() || !actor.has(Permission::GrantRoles) {
                return Ok(actor);
            }
        }
    }

    async fn insert_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: RoleKey,
    ) -> laravel::Result<RoleGrantData> {
        let tx = postgres_transaction(tx)?;

        // PostgreSQL text cannot contain NUL, so such a key cannot exist in the catalog.
        let catalog_role = if role.as_str().contains('\0') {
            None
        } else {
            sqlx::query_file_scalar!("database/queries/find_grantable_role.sql", role.as_str())
                .fetch_optional(&mut *tx.native().await?)
                .await?
        };
        let Some(role) = catalog_role else {
            laravel::validation::invalid!(role => "The selected role is invalid.");
        };

        let result = sqlx::query_file!(
            "database/queries/grant_role.sql",
            permit.recipient_id.to_string(),
            role.as_str()
        )
        .execute(&mut *tx.native().await?)
        .await;

        match result {
            Ok(result) => Ok(RoleGrantData {
                user_id: permit.recipient_id,
                role,
                created: result.rows_affected() == 1,
            }),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
            Err(error) => Err(error.into()),
        }
    }
}

impl Permission {
    /// Checks whether the account currently has this permission in the supplied transaction.
    ///
    /// # Errors
    ///
    /// Returns 403 if the account lacks the permission. Lookup and catalog decoding errors propagate.
    pub async fn require_in(self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<()> {
        let permissions = DatabaseRolesRepository.permissions(tx, actor_id).await?;

        if permissions.contains(&self) {
            Ok(())
        } else {
            Err(laravel::abort(403))
        }
    }
}
