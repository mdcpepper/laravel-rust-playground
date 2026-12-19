//! The authenticated user listing endpoint.

use std::{future::ready, marker::PhantomData};

use laravel::{
    axum::{extract::FromRequestParts, http::request::Parts},
    container::Inject,
    db, pagination,
};

use kernel::api_errors::ApiError;
use kernel::pagination::PageSchema;
use roles::Authorized;

use crate::{ListUsers, ListUsersAction, User, http::responses::UserListPageResponse, repository::UsersRepository};

/// User listing handlers for the injected directory action.
#[derive(Debug)]
pub struct Users<S>(PhantomData<S>);

#[api_docs_macros::documented(operations)]
impl<R: UsersRepository> Users<ListUsersAction<R>> {
    /// List active accounts.
    ///
    /// `GET /api/users` lists active accounts. The session account or bearer
    /// token owner must hold `users.list`. A token must also include that scope.
    ///
    /// Use `?page=2` to request the second page. A missing, invalid or
    /// zero page number selects page 1. Valid page numbers above
    /// 4,294,967,295 are capped at that value.
    /// Accounts are ordered by ascending ULID, 15 per page. Unverified
    /// registrations are included. Pending invitees are excluded from both
    /// `data` and `total`.
    ///
    /// Returns `200` with a JSON page. This excerpt omits the pagination
    /// links and URLs.
    ///
    /// ```json
    /// {
    ///   "data": [
    ///     {
    ///       "id": "01arz3ndektsv4rrffq69g5fav",
    ///       "name": "Alex Lee",
    ///       "email": "alex@example.com"
    ///     }
    ///   ],
    ///   "current_page": 2, "per_page": 15, "last_page": 2,
    ///   "from": 16, "to": 16, "total": 16
    /// }
    /// ```
    ///
    /// A page past the end has an empty `data` array and retains the total.
    /// The directory rechecks `users.list` before counting accounts.
    /// A page already open can finish after the grant is revoked.
    ///
    /// # Errors
    ///
    /// Returns `401` for missing or invalid credentials and `403` for a missing grant or scope.
    /// Neither denial includes `data` or `total`. A storage or row decoding
    /// error fails the entire response.
    #[utoipa::path(
        get, path = "/api/users", tag = "Users",
        operation_id = "listUsers",
        summary = "List active users",
        description = "Use each account's `id` in `data` for role assignments. \
            The list includes unverified registrations and excludes pending invitees from both `data` and `total`.\n\n\
            Requires `users.list`. Follow `next_page_url` to read the next page.",
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "Up to 15 accounts sorted by ID.",
                body = crate::http::responses::UserListPage,
                example = json!(PageSchema::example("/api/users", vec![serde_json::json!({
                    "id": "01arz3ndektsv4rrffq69g5fav", "name": "Alex Lee", "email": "alex@example.com"
                })]))),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "The account or bearer token lacks `users.list`.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
        )
    )]
    pub async fn index(
        reader: Authorized<User, ListUsers>,
        list_users: Inject<ListUsersAction<R>>,
    ) -> laravel::Result<UserListPageResponse> {
        db::transaction(async |tx| {
            let page = list_users.execute(reader.permit(), tx).await?;

            UserListPageResponse::from_page(page).await
        })
        .await
    }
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
    use laravel::{auth::Authenticatable, prelude::route, stream::iter, testing::prelude::*};

    use test_accounts::Account;

    use crate::{
        ListUsersAction, UserData, UsersPage,
        repository::MockUsersRepository,
        testing::{assign_reader, mock_accounts_app, verified_user},
    };

    /// The user handler registered by the mock account provider.
    type Users = super::Users<ListUsersAction<MockUsersRepository>>;

    /// Checks the JSON field selection and page boundaries for the final two accounts.
    #[laravel::test(app = mock_accounts_app)]
    async fn lists_the_requested_page_as_user_resources(app: Application) -> laravel::Result<()> {
        let reader = verified_user().await?;

        assign_reader(&reader).await?;

        let users = vec![
            Ok(UserData {
                id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse().map_err(laravel::Error::msg)?,
                name: "Ada".into(),
                email: "ada@example.com".into(),
            }),
            Ok(UserData {
                id: "01ARZ3NDEKTSV4RRFFQ69G5FAW".parse().map_err(laravel::Error::msg)?,
                name: "Lin".into(),
                email: "lin@example.com".into(),
            }),
        ];

        let page = UsersPage::paginate(2, 17, |_, _| iter(users));
        app.swap(ListUsersAction::with_page(page));

        app.get(route!(Users::index, page = 2)?)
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
                    { "id": "01arz3ndektsv4rrffq69g5fav", "name": "Ada", "email": "ada@example.com" },
                    { "id": "01arz3ndektsv4rrffq69g5faw", "name": "Lin", "email": "lin@example.com" }
                ]),
            );
        Ok(())
    }

    /// Checks that a failed row read returns a server error without exposing a partial page.
    #[laravel::test(app = mock_accounts_app)]
    async fn a_row_error_fails_the_entire_response(app: Application) -> laravel::Result<()> {
        let reader = verified_user().await?;

        assign_reader(&reader).await?;

        let account = Account::by_id(reader.auth_id()).await?;

        let rows = vec![
            Ok(UserData {
                id: account.id.into(),
                name: account.name.into(),
                email: account.email.into(),
            }),
            Err(laravel::Error::msg("row read failed")),
        ];

        let page = UsersPage::paginate(1, 2, |_, _| iter(rows));
        app.swap(ListUsersAction::with_page(page));

        app.get(route!(Users::index)?)
            .acting_as(&reader)
            .await
            .assert_status(500)
            .assert_json_missing_path("data");

        Ok(())
    }
}
