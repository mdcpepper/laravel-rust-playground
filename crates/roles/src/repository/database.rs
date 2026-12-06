//! Checked PostgreSQL queries for role definitions and assignments.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

use super::{RolesRepository, revocation};

use kernel::database::postgres_transaction;
use laravel::{
    db::{AnyTransaction, Transaction},
    routing::Params,
    str::Ulid,
};
use sqlx::{PgConnection, Postgres};

use crate::data::{RoleChanges, RoleDefinition};
use crate::{GrantRoles, Permission, PermissionCatalog, Permit, RoleGrantData, RoleKey, UserPermissions};

/// Stores role policy and grants in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseRolesRepository;

#[expect(
    clippy::elidable_lifetime_names,
    reason = "Mockall needs a named transaction lifetime"
)]
#[cfg_attr(test, mockall::automock)]
impl RolesRepository for DatabaseRolesRepository {
    async fn definitions<'conn>(&self, tx: &mut AnyTransaction<'conn>) -> laravel::Result<Vec<RoleDefinition>> {
        let tx = postgres_transaction(tx)?;

        Ok(
            sqlx::query_file_as!(RoleDefinition, "database/queries/role_definitions.sql", None::<&str>)
                .fetch_all(&mut *tx.native().await?)
                .await?,
        )
    }

    async fn grantable_roles<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
    ) -> laravel::Result<Vec<RoleDefinition>> {
        Ok(sqlx::query_file_as!(
            RoleDefinition,
            "database/queries/grantable_roles.sql",
            actor_id.to_string()
        )
        .fetch_all(&mut *postgres_transaction(tx)?.native().await?)
        .await?)
    }

    async fn create<'conn>(&self, tx: &mut AnyTransaction<'conn>, role: &RoleDefinition) -> laravel::Result<()> {
        let tx = postgres_transaction(tx)?;

        let inserted = sqlx::query_file!("database/queries/create_role.sql", role.key.as_str(), &role.name)
            .execute(&mut *tx.native().await?)
            .await?;

        if inserted.rows_affected() == 0 {
            laravel::validation::invalid!(key => "This role key is already in use.");
        }

        set_permissions(tx, &role.key, &role.permissions).await?;
        set_grant_rules(tx, &role.key, &role.grantable_roles).await
    }

    async fn lock_role<'conn>(&self, tx: &mut AnyTransaction<'conn>, key: &RoleKey) -> laravel::Result<bool> {
        let tx = postgres_transaction(tx)?;

        let role = sqlx::query_file_scalar!("database/queries/lock_role.sql", key.as_str())
            .fetch_optional(&mut *tx.native().await?)
            .await?;

        Ok(role.is_some())
    }

    async fn lock_revocation_accounts<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor: Ulid,
        recipient: Ulid,
    ) -> laravel::Result<bool> {
        revocation::lock_accounts(postgres_transaction(tx)?, actor, recipient).await
    }

    async fn remove_assignment<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        recipient: Ulid,
        role: &RoleKey,
    ) -> laravel::Result<()> {
        revocation::remove_assignment(postgres_transaction(tx)?, recipient, role).await
    }

    async fn edit<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        key: &RoleKey,
        changes: RoleChanges,
    ) -> laravel::Result<RoleDefinition> {
        let tx = postgres_transaction(tx)?;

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

    async fn permissions<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        user_id: Ulid,
    ) -> laravel::Result<Vec<Permission>> {
        let tx = postgres_transaction(tx)?;

        let keys = sqlx::query_file_scalar!("database/queries/account_permissions.sql", user_id.to_string())
            .fetch_all(&mut *tx.native().await?)
            .await?;

        let config = laravel::config();
        let catalog = config.section::<PermissionCatalog>();

        keys.iter().map(|key| catalog.decode(key)).collect()
    }

    async fn lock_permission<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
        permission: Permission,
    ) -> laravel::Result<bool> {
        let tx = postgres_transaction(tx)?;

        let grant = sqlx::query_file_scalar!(
            "database/queries/lock_permission.sql",
            actor_id.to_string(),
            permission.key()
        )
        .fetch_optional(&mut *tx.native().await?)
        .await?;

        Ok(grant.is_some())
    }

    async fn lock_recipient<'conn>(&self, tx: &mut AnyTransaction<'conn>, id: Ulid) -> laravel::Result<bool> {
        let recipient = sqlx::query_file_scalar!("database/queries/lock_grant_recipient.sql", id.to_string())
            .fetch_optional(&mut *postgres_transaction(tx)?.native().await?)
            .await?;

        Ok(recipient.is_some())
    }

    async fn authorize_and_grant<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> laravel::Result<RoleGrantData> {
        let grant = self.authorize_grant(tx, actor_id, recipient).await?;

        grant.insert_role(role?).await
    }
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

/// Locks one assigned role, its grant permission and its direct rule for the target.
///
/// # Errors
///
/// Returns a database error if the path cannot be checked.
async fn lock_grant_path(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Ulid,
    target: &RoleKey,
) -> laravel::Result<bool> {
    loop {
        let granted = sqlx::query_file_scalar!(
            "database/queries/lock_grant_path.sql",
            actor_id.to_string(),
            target.as_str()
        )
        .fetch_one(&mut *tx.native().await?)
        .await?;

        if let Some(granted) = granted {
            return Ok(granted);
        }
    }
}

impl DatabaseRolesRepository {
    /// Checks the actor’s general permission and locks the eligible recipient before field validation.
    ///
    /// # Errors
    ///
    /// Propagates lookup errors, policy denials, and invalid recipient input.
    async fn authorize_grant<'tx, 'conn>(
        &self,
        tx: &'tx mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
    ) -> laravel::Result<LockedGrant<'tx, 'conn>> {
        let actor = UserPermissions {
            id: actor_id,
            permissions: self.permissions(tx, actor_id).await?,
        };

        let permit = Permit::<GrantRoles>::issue(&actor, recipient).await?;

        if !self.lock_recipient(tx, permit.recipient_id).await? {
            return Err(laravel::abort(404));
        }

        Ok(LockedGrant {
            tx: postgres_transaction(tx)?,
            actor_id,
            recipient_id: permit.recipient_id,
        })
    }
}

/// A grant for a locked recipient, awaiting authorization for the specific role.
struct LockedGrant<'tx, 'conn> {
    /// Transaction holding the recipient lock.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Actor whose assigned role must authorize the requested key.
    actor_id: Ulid,

    /// Recipient approved by the grant policy after the lock was acquired.
    recipient_id: Ulid,
}

impl LockedGrant<'_, '_> {
    /// Inserts the role for the approved recipient in the transaction that authorized it.
    ///
    /// # Errors
    ///
    /// Returns 422 for an invalid role or 403 without a qualifying path. Storage errors propagate.
    async fn insert_role(self, role: RoleKey) -> laravel::Result<RoleGrantData> {
        if !role.is_valid() {
            laravel::validation::invalid!(role => "The selected role is invalid.");
        }

        let catalog_role = sqlx::query_file_scalar!("database/queries/find_role.sql", role.as_str())
            .fetch_optional(&mut *self.tx.native().await?)
            .await?;

        let Some(role) = catalog_role else {
            laravel::validation::invalid!(role => "The selected role is invalid.");
        };

        if !lock_grant_path(self.tx, self.actor_id, &role).await? {
            return Err(laravel::abort(403));
        }

        match insert_assignment(&mut *self.tx.native().await?, self.recipient_id, &role).await {
            Ok(created) => Ok(RoleGrantData {
                user_id: self.recipient_id,
                role,
                created,
            }),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
            Err(error) => Err(error.into()),
        }
    }
}

/// Inserts an assignment on the caller's transaction connection, returning true for a new row.
///
/// # Errors
///
/// Returns the database error if the insert fails.
pub(crate) async fn insert_assignment(
    connection: &mut PgConnection,
    recipient: Ulid,
    role: &RoleKey,
) -> sqlx::Result<bool> {
    let result = sqlx::query_file!("database/queries/grant_role.sql", recipient.to_string(), role.as_str())
        .execute(connection)
        .await?;

    Ok(result.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second matching implementation makes type inference fail if the function accepts these arguments.
    macro_rules! assert_cannot_call {
        ($function:expr, ($($argument:ty),+)) => {{
            trait RejectsArguments<Marker> {
                fn check(&self) {}
            }

            impl<F> RejectsArguments<()> for F {}
            impl<F, R> RejectsArguments<bool> for F where F: FnOnce($($argument),+) -> R {}

            $function.check();
        }};
    }

    /// Only the writer that holds the lock can insert, and it accepts just the role key.
    #[test]
    fn insert_requires_the_checked_transaction_and_recipient() {
        type Grant = LockedGrant<'static, 'static>;
        type Transaction = &'static mut AnyTransaction<'static>;

        fn accepts_checked_grant<F: Future<Output = laravel::Result<RoleGrantData>>>(
            _: impl FnOnce(Grant, RoleKey) -> F,
        ) {
        }

        let insert = Grant::insert_role;

        accepts_checked_grant(insert);

        assert_cannot_call!(insert, (&'static Permit<GrantRoles>, RoleKey));
        assert_cannot_call!(insert, (Grant, Transaction, RoleKey));
        assert_cannot_call!(insert, (Grant, Ulid, RoleKey));
    }
}
