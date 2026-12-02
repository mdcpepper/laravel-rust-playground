//! The role grant endpoint for an individual user.

use laravel::{
    auth::{Authenticatable, Authenticated},
    container::Inject,
    routing::Params,
    str::Ulid,
    validation::Valid,
};

use crate::{Role, RolesService, http::responses::RoleGrantResponse};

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
    manager: Authenticated<U>,
    recipient: laravel::Result<Params<Ulid>>,
    service: Inject<RolesService>,
    input: laravel::Result<Valid<GrantRole>>,
) -> laravel::Result<RoleGrantResponse> {
    let grant = service
        .grant_role_as(&manager, recipient, input.map(|input| input.role))
        .await?;

    Ok(RoleGrantResponse::from(grant))
}

/// Exercises the grant handler with controlled role lookups and writes.
#[cfg(test)]
mod tests {
    use mockall::predicate::eq;

    use laravel::testing::prelude::*;

    use crate::{
        Role, RoleGrantData, RolesService,
        repository::MockRolesRepository,
        testing::fixtures::{TestAccount, roles_app},
    };

    /// Passes the signed-in manager, route recipient, and requested role to the repository.
    #[laravel::test(app = roles_app)]
    async fn returns_the_created_role_assignment(app: Application) -> laravel::Result<()> {
        let manager = TestAccount::create().await?;
        let recipient = TestAccount::create().await?;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_locked_account_roles()
            .with(eq(manager.id))
            .once()
            .return_once(|_| Ok(vec![Role::Manager]));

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

        let mut repository = MockRolesRepository::new();

        repository
            .expect_locked_account_roles()
            .with(eq(manager.id))
            .once()
            .return_once(|_| Ok(vec![Role::Manager]));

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
