//! Checked PostgreSQL queries for account role assignments.

use kernel::database::postgres_transaction;
use laravel::{db::AnyTransaction, str::Ulid};

use super::RolesRepository;
use crate::{GrantRoles, Permission, Permit, Role, RoleGrantData};

/// Reads and writes account role assignments in PostgreSQL.
#[derive(Debug)]
pub(super) struct DatabaseRolesRepository;

impl RolesRepository for DatabaseRolesRepository {
    async fn roles(&self, tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Role>> {
        let tx = postgres_transaction(tx)?;

        Ok(
            sqlx::query_file_scalar!("database/queries/user_roles.sql", user_id.to_string())
                .fetch_all(&mut *tx.native().await?)
                .await?,
        )
    }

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

    async fn lock_roles(&self, tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Role>> {
        let tx = postgres_transaction(tx)?;

        Ok(
            sqlx::query_file_scalar!("database/queries/lock_user_roles.sql", user_id.to_string())
                .fetch_all(&mut *tx.native().await?)
                .await?,
        )
    }

    async fn insert_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        let tx = postgres_transaction(tx)?;

        let result = sqlx::query_file!(
            "database/queries/grant_role.sql",
            permit.recipient_id.to_string(),
            role as Role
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
