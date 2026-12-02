//! The authenticated user listing endpoint.

use std::future::ready;

use laravel::{
    axum::{extract::FromRequestParts, http::request::Parts},
    container::Inject,
    db, pagination,
};

use roles::Authorized;

use crate::{ListUsers, User, UsersService, http::responses::UserListPageResponse};

/// Lists users in ascending ID order, 15 per page.
///
/// # Errors
///
/// Returns a database error if counting or loading the users fails.
pub async fn index(
    reader: Authorized<User, ListUsers>,
    service: Inject<UsersService>,
) -> laravel::Result<UserListPageResponse> {
    db::transaction(async |tx| {
        let page = service.list_users(reader.permit(), tx).await?;

        UserListPageResponse::from_page(page).await
    })
    .await
}

impl<S: Send + Sync> FromRequestParts<S> for ListUsers {
    type Rejection = laravel::Error;

    fn from_request_parts(_: &mut Parts, _: &S) -> impl Future<Output = laravel::Result<Self>> + Send {
        ready(Ok(Self {
            page: pagination::current_page(),
        }))
    }
}

/// Checks JSON pagination and how the endpoint handles a failed row read.
#[cfg(test)]
mod tests {
    use laravel::{
        stream::{StreamExt, iter},
        testing::prelude::*,
    };
    use roles::{Role, testing::with_roles};

    use crate::{User, UserData, UsersPage, UsersService, testing::users_app};

    /// Checks the JSON field selection and page boundaries for the final two accounts.
    #[laravel::test(app = users_app)]
    async fn lists_the_requested_page_as_user_resources(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;
        app.swap(with_roles(reader.id, vec![Role::Staff, Role::Manager]));

        let users = vec![
            Ok(UserData {
                id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse()?,
                name: "Ada".into(),
                email: "ada@example.com".into(),
            }),
            Ok(UserData {
                id: "01ARZ3NDEKTSV4RRFFQ69G5FAW".parse()?,
                name: "Lin".into(),
                email: "lin@example.com".into(),
            }),
        ];

        app.swap(UsersService::with_page(UsersPage {
            rows: iter(users).boxed(),
            current_page: 2,
            per_page: 15,
            total: 17,
        }));

        app.get("/api/users?page=2")
            .acting_as(&reader)
            .await
            .assert_ok()
            .assert_header("content-type", "application/json")
            .assert_json_path("current_page", 2)
            .assert_json_path("per_page", 15)
            .assert_json_path("last_page", 2)
            .assert_json_path("total", 17)
            .assert_json_path("from", 16)
            .assert_json_path("to", 17)
            .assert_json_path(
                "data",
                json!([
                    { "id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "name": "Ada", "email": "ada@example.com" },
                    { "id": "01ARZ3NDEKTSV4RRFFQ69G5FAW", "name": "Lin", "email": "lin@example.com" }
                ]),
            );
        Ok(())
    }

    /// Checks that a failed row read returns a server error without exposing a partial page.
    #[laravel::test(app = users_app)]
    async fn a_row_error_fails_the_entire_response(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;
        app.swap(with_roles(reader.id, vec![Role::Staff, Role::Manager]));

        let rows = vec![
            Ok(UserData::from(reader.clone())),
            Err(laravel::Error::msg("row read failed")),
        ];

        app.swap(UsersService::with_page(UsersPage {
            rows: iter(rows).boxed(),
            current_page: 1,
            per_page: 15,
            total: 2,
        }));

        app.get("/api/users")
            .acting_as(&reader)
            .await
            .assert_status(500)
            .assert_json_missing_path("data");
        Ok(())
    }
}
