//! Granting a role to an individual account.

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
pub(crate) struct GrantRole {
    /// Role requested by the actor.
    #[validate(required)]
    role: RoleKey,
}

/// Role grants for the host's account model and injected roles service.
pub(crate) struct RoleGrants<U, S>(PhantomData<(U, S)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> RoleGrants<U, Service<R>> {
    /// `POST /api/users/{user}/roles` assigns a defined role to another account.
    ///
    /// Supply the recipient's ULID in the URL and the role's stable key in the
    /// `role` field. The signed-in actor must hold one role with `roles.grant`
    /// and a direct rule for that key. A chain of rules grants no further authority.
    ///
    /// # Grant a role to a listed account
    ///
    /// With a session that has `users.list`, call `GET /api/users`. Each `data[].id`
    /// is a canonical 26-character ULID string. This response excerpt shows one account.
    ///
    /// ```json
    /// {
    ///   "data": [
    ///     {
    ///       "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
    ///       "name": "Alex Lee",
    ///       "email": "alex@example.com"
    ///     }
    ///   ]
    /// }
    /// ```
    ///
    /// Use that ID to grant the `auditor` role.
    ///
    /// ```http
    /// POST /api/users/01ARZ3NDEKTSV4RRFFQ69G5FAV/roles HTTP/1.1
    /// Content-Type: application/json
    ///
    /// {"role": "auditor"}
    /// ```
    ///
    /// Returns `201` for a new assignment or `200` if the recipient already
    /// holds the role. Both responses contain the same fields.
    ///
    /// ```json
    /// {"user_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "role": "auditor"}
    /// ```
    ///
    /// # Errors
    ///
    /// - `401` for guests.
    /// - `403` without a qualifying direct rule or for a grant to yourself.
    /// - `404` for an invalid ULID, a missing account or a pending invitee.
    /// - `419` if the request fails the CSRF check.
    /// - `422` on `role` for a missing or unknown key.
    ///
    /// Authorization and recipient checks take precedence over field errors.
    /// Database failures propagate without creating an assignment.
    pub(crate) async fn store(
        actor: Authenticated<U>,
        recipient: laravel::Result<Params<Ulid>>,
        service: Inject<Service<R>>,
        input: laravel::Result<Valid<GrantRole>>,
    ) -> laravel::Result<RoleGrantResponse> {
        let recipient = recipient.map(|Params(id)| id);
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
