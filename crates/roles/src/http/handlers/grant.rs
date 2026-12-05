//! The role grant endpoint for an individual user.

use std::marker::PhantomData;

use laravel::{
    auth::{Authenticatable, Authenticated},
    container::Inject,
    routing::Params,
    str::Ulid,
    validation::Valid,
};

use crate::{RoleKey, http::responses::RoleGrantResponse, repository::RolesRepository, service::Service};

/// A single role to assign to the account identified by the route.
#[laravel::input]
#[derive(Debug)]
#[validate(authenticated)]
pub struct GrantRole {
    /// Role requested by the actor.
    #[validate(required)]
    pub role: RoleKey,
}

/// Role grants for the host's account model and injected roles service.
pub(crate) struct RoleGrants<U, S>(PhantomData<(U, S)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> RoleGrants<U, Service<R>> {
    /// Grants the requested role to another account.
    ///
    /// # Grant a role to a listed account
    ///
    /// With a session that has `users.list`, call `GET /api/users`. Each `data[].id`
    /// is a canonical 26-character ULID string. This response excerpt shows one account.
    ///
    /// ```json
    /// {
    ///   "data": [
    ///     { "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "name": "Alex Lee", "email": "alex@example.com" }
    ///   ]
    /// }
    /// ```
    ///
    /// With `roles.grant`, use the recipient’s listed ID in the URL to assign a defined role.
    ///
    /// ```http
    /// POST /api/users/01ARZ3NDEKTSV4RRFFQ69G5FAV/roles HTTP/1.1
    /// Content-Type: application/json
    ///
    /// {"role":"auditor"}
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an authorization, validation, missing-recipient, or database error.
    pub(crate) async fn store(
        actor: Authenticated<U>,
        recipient: laravel::Result<Params<Ulid>>,
        service: Inject<Service<R>>,
        input: laravel::Result<Valid<GrantRole>>,
    ) -> laravel::Result<RoleGrantResponse> {
        let grant = service
            .grant_role_as(&actor, recipient, input.map(|Valid(input)| input.role))
            .await?;

        Ok(RoleGrantResponse::from(grant))
    }
}

/// Exercises the grant handler when the repository fails.
#[cfg(test)]
mod tests {
    use laravel::{prelude::route, testing::prelude::*};

    use crate::{
        repository::MockRolesRepository,
        service::Service,
        testing::{TestAccount, mock_roles_app},
    };

    /// A failed repository write returns an error without an assignment in the response.
    #[laravel::test(app = mock_roles_app)]
    async fn a_grant_error_fails_the_response(app: Application) -> laravel::Result<()> {
        type RoleGrants = super::RoleGrants<TestAccount, Service<MockRolesRepository>>;

        let actor = TestAccount::new();
        let recipient = TestAccount::new();

        let mut repository = MockRolesRepository::new();

        repository
            .expect_authorize_and_grant()
            .once()
            .return_once(|_, _, _, _| Err(laravel::Error::msg("role grant failed")));

        app.swap(Service { repository });

        app.post(route!(RoleGrants::store, recipient.id)?)
            .acting_as(&actor)
            .json(json!({ "role": "auditor" }))
            .await
            .assert_status(500)
            .assert_json_missing_path("role");

        Ok(())
    }
}
