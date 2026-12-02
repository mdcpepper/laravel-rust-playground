//! The role grant endpoint for an individual user.

use laravel::{auth::Authenticatable, container::Inject, db, str::Ulid, validation::Valid};

use crate::{Authorized, GrantRoles, Role, RolesService, http::responses::RoleGrantResponse};

/// A single role to assign to the account identified by the route.
#[laravel::input]
#[derive(Debug)]
#[validate(authenticated)]
pub struct GrantRole {
    /// Role requested by the manager.
    #[validate(required)]
    pub role: Role,
}

/// Grants the requested role to another account.
///
/// # Errors
///
/// Returns an authorization, validation, missing-recipient, or database error.
pub async fn store<U: Authenticatable<Id = Ulid>>(
    manager: Authorized<U, GrantRoles>,
    service: Inject<RolesService>,
    Valid(input): Valid<GrantRole>,
) -> laravel::Result<RoleGrantResponse> {
    db::transaction(async |tx| {
        let grant = service.grant_role(manager.permit(), tx, input.role).await?;

        Ok(RoleGrantResponse::from(grant))
    })
    .await
}

/// Exercises the grant handler with controlled role lookups and writes.
#[cfg(test)]
mod tests {
    use laravel::testing::prelude::*;

    use crate::{
        Role, RoleGrantData, RolesService,
        testing::{
            fixtures::{TestAccount, roles_app},
            roles_for,
        },
    };

    /// Passes the signed-in manager, route recipient, and requested role to the repository.
    #[laravel::test(app = roles_app)]
    async fn returns_the_created_role_assignment(app: Application) -> laravel::Result<()> {
        let manager = TestAccount::create().await?;
        let recipient = TestAccount::create().await?;

        let mut repository = roles_for(manager.id, vec![Role::Manager]);
        repository
            .expect_grant()
            .withf(move |permit, role| {
                permit.manager_id == manager.id && permit.recipient_id == recipient.id && *role == Role::Staff
            })
            .once()
            .returning(|permit, role| {
                Ok(RoleGrantData {
                    user_id: permit.recipient_id,
                    role,
                    created: true,
                })
            });

        app.swap(RolesService::with_repository(repository));

        app.post(format!("/api/users/{}/roles", recipient.id))
            .acting_as(&manager)
            .json(json!({ "role": "staff" }))
            .await
            .assert_status(201)
            .assert_exact_json(json!({ "user_id": recipient.id, "role": "staff" }));

        Ok(())
    }

    /// A failed repository write returns an error without an assignment in the response.
    #[laravel::test(app = roles_app)]
    async fn a_grant_error_fails_the_response(app: Application) -> laravel::Result<()> {
        let manager = TestAccount::create().await?;
        let recipient = TestAccount::create().await?;

        let mut repository = roles_for(manager.id, vec![Role::Manager]);

        repository
            .expect_grant()
            .withf(move |permit, role| {
                permit.manager_id == manager.id && permit.recipient_id == recipient.id && *role == Role::Staff
            })
            .once()
            .returning(|_, _| Err(laravel::Error::msg("role grant failed")));

        app.swap(RolesService::with_repository(repository));

        app.post(format!("/api/users/{}/roles", recipient.id))
            .acting_as(&manager)
            .json(json!({ "role": "staff" }))
            .await
            .assert_status(500)
            .assert_json_missing_path("role");

        Ok(())
    }
}
