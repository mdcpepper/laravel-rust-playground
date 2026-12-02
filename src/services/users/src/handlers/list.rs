use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::pagination::{self, Paginator};
use laravel::prelude::Json;

use crate::resources::UserResource;
use crate::{User, UsersService};

/// Lists users in ascending ID order, 15 per page.
///
/// # Errors
///
/// Returns a database error if counting or loading the users fails.
pub async fn index(
    _: Authenticated<User>,
    service: Inject<UsersService>,
) -> laravel::Result<Json<Paginator<UserResource>>> {
    let users = service.list_users(pagination::current_page()).await?;

    Ok(Json(users.paginator.map(UserResource::from)))
}

#[cfg(test)]
mod tests {
    use laravel::model::Users;
    use laravel::pagination::Paginator;
    use laravel::testing::prelude::*;
    use laravel::time::Timestamp;
    use mockall::predicate::eq;

    use crate::repository::MockUsersRepository;
    use crate::{User, UserData, UsersPage, UsersService, UsersServiceProvider};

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

    #[laravel::test]
    async fn lists_the_requested_page_as_user_resources() {
        let users = vec![
            UserData {
                id: 21,
                name: "Ada".into(),
                email: "ada@example.com".into(),
            },
            UserData {
                id: 24,
                name: "Lin".into(),
                email: "lin@example.com".into(),
            },
        ];
        let mut repository = MockUsersRepository::new();
        repository.expect_list().with(eq(2)).once().return_once(move |page| {
            let page = UsersPage {
                paginator: Paginator::new(users, 17, 15, page),
            };
            Box::pin(std::future::ready(Ok(page)))
        });

        let app = Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_providers(|providers| {
                providers.add(UsersServiceProvider::default());
            })
            .with_auth(|auth, _| {
                auth.session::<Users<User>>();
            })
            .create();
        app.swap(UsersService::with_repository(repository));

        app.get("/api/users?page=2")
            .acting_as(&signed_in_reader())
            .await
            .assert_ok()
            .assert_json_path("current_page", 2)
            .assert_json_path("per_page", 15)
            .assert_json_path("last_page", 2)
            .assert_json_path("total", 17)
            .assert_json_path(
                "data",
                json!([
                    { "id": 21, "name": "Ada", "email": "ada@example.com" },
                    { "id": 24, "name": "Lin", "email": "lin@example.com" }
                ]),
            );
    }
}
