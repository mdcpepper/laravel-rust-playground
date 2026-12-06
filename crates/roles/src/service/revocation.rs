//! Transactional removal of an approved role assignment.

use laravel::db::AnyTransaction;

use super::Service;
use crate::{Permit, RevokeRole, repository::RolesRepository};

impl<R: RolesRepository> Service<R> {
    /// Removes the approved assignment in the caller's transaction. An absent
    /// assignment succeeds as long as the recipient and role still exist.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost management authority, 404 for a missing account or role,
    /// or a database error.
    pub async fn revoke_role(&self, permit: &Permit<RevokeRole>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
        self.repository.revoke(tx, permit).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, routing::Params, testing::prelude::*};

    use crate::{
        ActingUser, RevokeRole, RoleKey, RolesService,
        testing::{management_account, roles_app},
    };

    /// Losing management authority invalidates an issued permit for an existing assignment.
    #[laravel::test(app = roles_app)]
    async fn stale_revocation_permit_cannot_remove_an_assignment(app: Application) -> laravel::Result<()> {
        let manager = management_account().await?;

        let actor = ActingUser::new(manager.clone());

        let revoke = actor
            .permit::<RevokeRole>(Ok(Params((manager.id.to_string(), RoleKey::new("manager")))))
            .await?;

        app.patch("/api/roles/manager")
            .acting_as(&manager)
            .json(json!({"name":"Former managers","permissions":["roles.grant"]}))
            .await
            .assert_ok();

        let service = app.resolve::<RolesService>().await;

        let denied = db::transaction(async |tx| service.revoke_role(&revoke, tx).await).await;

        assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

        app.assert_database_has("user_roles", json!({"user_id":manager.id,"role":"manager"}))
            .await;

        Ok(())
    }
}
