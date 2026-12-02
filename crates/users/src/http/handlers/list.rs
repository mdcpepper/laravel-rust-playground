//! The authenticated user listing endpoint.

use laravel::{auth::Authenticated, container::Inject, db, pagination};

use crate::{User, UsersService, http::responses::UserListPageResponse};

/// Lists users in ascending ID order, 15 per page.
///
/// # Errors
///
/// Returns a database error if counting or loading the users fails.
pub async fn index(_: Authenticated<User>, service: Inject<UsersService>) -> laravel::Result<UserListPageResponse> {
    db::transaction(async |tx| {
        let page = service.list_users(tx, pagination::current_page()).await?;

        UserListPageResponse::from_page(page).await
    })
    .await
}

/// Checks JSON pagination and how the endpoint handles a failed row read.
#[cfg(test)]
mod tests {
    use mockall::predicate::eq;

    use laravel::{model::Users, testing::prelude::*, time::Timestamp};

    use crate::{
        User, UserData, UsersPage, UsersService, UsersServiceProvider, data::UserRows, repository::MockUsersRepository,
    };

    /// Supplies the authenticated account for requests to the directory.
    fn signed_in_reader() -> User {
        User {
            id: 1,
            name: "Reader".to_owned(),
            email: "reader@example.com".to_owned(),
            email_verified_at: None,
            password: "unused".into(),
            remember_token: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
            __connection: laravel::model::__Connection::default(),
        }
    }

    /// Serves the supplied directory page through the registered users endpoint.
    fn app_with_page(page: UsersPage<'static>) -> Application {
        let mut repository = MockUsersRepository::new();

        repository
            .expect_page()
            .with(eq(page.current_page()))
            .once()
            .return_once(move |_| Ok(page));

        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(UsersServiceProvider::default());
            })
            .with_auth(|auth, _| {
                auth.session::<Users<User>>();
            })
            .refresh_database()
            .create();

        app.swap(UsersService::with_repository(repository));

        app
    }

    /// Checks the JSON field selection and page boundaries for the final two accounts.
    #[laravel::test]
    async fn lists_the_requested_page_as_user_resources() {
        let users = vec![
            Ok(UserData {
                id: 21,
                name: "Ada".into(),
                email: "ada@example.com".into(),
            }),
            Ok(UserData {
                id: 24,
                name: "Lin".into(),
                email: "lin@example.com".into(),
            }),
        ];

        let app = app_with_page(UsersPage {
            rows: UserRows::InMemory(users.into_iter()),
            current_page: 2,
            per_page: 15,
            total: 17,
        });

        app.get("/api/users?page=2")
            .acting_as(&signed_in_reader())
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
                    { "id": 21, "name": "Ada", "email": "ada@example.com" },
                    { "id": 24, "name": "Lin", "email": "lin@example.com" }
                ]),
            );
    }

    /// Checks that a failed row read returns a server error without exposing a partial page.
    #[laravel::test]
    async fn a_row_error_fails_the_entire_response() {
        let rows = vec![
            Ok(UserData::from(signed_in_reader())),
            Err(laravel::Error::msg("row read failed")),
        ];

        let app = app_with_page(UsersPage {
            rows: UserRows::InMemory(rows.into_iter()),
            current_page: 1,
            per_page: 15,
            total: 2,
        });

        app.get("/api/users")
            .acting_as(&signed_in_reader())
            .await
            .assert_status(500)
            .assert_json_missing_path("data");
    }
}
