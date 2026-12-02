use laravel::model::Users;
use laravel::pagination::Paginator;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use mockall::predicate::eq;

use crate::repository::MockUsersRepository;
use crate::{User, UsersServiceProvider};

fn user(id: i64, name: &str, email: &str) -> User {
    User {
        id,
        name: name.to_owned(),
        email: email.to_owned(),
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
    let users = vec![user(21, "Ada", "ada@example.com"), user(24, "Lin", "lin@example.com")];
    let mut repository = MockUsersRepository::new();
    repository
        .expect_list()
        .with(eq(2))
        .once()
        .return_once(move |page| Box::pin(std::future::ready(Ok(Paginator::new(users, 17, 15, page)))));

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(UsersServiceProvider::new(repository));
        })
        .with_auth(|auth, _| {
            auth.session::<Users<User>>();
        })
        .create();

    app.get("/api/users?page=2")
        .acting_as(&user(1, "Reader", "reader@example.com"))
        .await
        .assert_ok()
        .assert_json_path("current_page", 2)
        .assert_json_path("total", 17)
        .assert_json_path(
            "data",
            json!([
                { "id": 21, "name": "Ada", "email": "ada@example.com" },
                { "id": 24, "name": "Lin", "email": "lin@example.com" }
            ]),
        );
}
