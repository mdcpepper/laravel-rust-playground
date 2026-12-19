//! Authenticated requests for tests that compose actions directly.

use std::{
    pin::Pin,
    sync::{Mutex, mpsc::sync_channel},
};

use laravel::{
    Application,
    auth::Authenticatable,
    container::Inject,
    routing::Router,
    str::Ulid,
    testing::{MakesHttpRequests, TestRequest, TestResponse},
};

use roles::ActingUser;
use users::User;

/// One action invocation, invoked by the authenticated test handler.
type Exercise<U> = Box<dyn FnOnce(ActingUser<U>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Runs the installed exercise inside the HTTP request that authenticated its actor.
pub fn routes<U: Authenticatable<Id = Ulid>>(route: &mut Router) {
    route
        .get(
            "/test/actor",
            async |actor: ActingUser<U>, exercise: Inject<Mutex<Option<Exercise<U>>>>| -> laravel::Result<()> {
                let run = exercise
                    .lock()
                    .map_err(|_poisoned| laravel::Error::msg("Exercise lock poisoned"))?
                    .take()
                    .ok_or_else(|| laravel::Error::msg("Missing actor exercise"))?;

                run(actor).await;

                Ok(())
            },
        )
        .middleware(roles::api_credentials::<U>());
}

/// Supplies the guard identity directly so the request can use an uncommitted account.
///
/// # Errors
///
/// Returns the exercise error or a channel error if the handler sent no result.
///
/// # Panics
///
/// Panics if the actor request fails or an assertion in the exercise fails.
pub async fn with_actor<
    U: Authenticatable<Id = Ulid>,
    T: Send + 'static,
    F: Future<Output = laravel::Result<T>> + Send + 'static,
>(
    app: &Application,
    user: &U,
    run: impl FnOnce(Application, ActingUser<U>) -> F + Send + 'static,
) -> laravel::Result<T> {
    exercise(app, app.get("/api/test/actor").acting_as(user), run).await
}

/// Restores the user through the session guard using the login response cookies.
///
/// # Errors
///
/// Returns the exercise error or a channel error if the handler sent no result.
///
/// # Panics
///
/// Panics if the actor request fails or an assertion in the exercise fails.
pub async fn with_session<T: Send + 'static, F: Future<Output = laravel::Result<T>> + Send + 'static>(
    app: &Application,
    login: &TestResponse,
    run: impl FnOnce(Application, ActingUser<User>) -> F + Send + 'static,
) -> laravel::Result<T> {
    exercise(app, app.get("/api/test/actor").with_cookies_from(login), run).await
}

/// Runs the exercise once in an authenticated request and returns its result after the request ends.
///
/// # Errors
///
/// Returns the exercise error or a channel error if the handler sent no result.
///
/// # Panics
///
/// Panics if the actor request fails or an assertion in the exercise fails.
async fn exercise<
    U: Authenticatable<Id = Ulid>,
    T: Send + 'static,
    F: Future<Output = laravel::Result<T>> + Send + 'static,
>(
    app: &Application,
    request: TestRequest,
    run: impl FnOnce(Application, ActingUser<U>) -> F + Send + 'static,
) -> laravel::Result<T> {
    let (send, receive) = sync_channel(1);

    let host = app.clone();

    let exercise: Exercise<U> = Box::new(move |actor| {
        Box::pin(async move {
            let _sent = send.send(run(host, actor).await);
        })
    });

    app.swap(Mutex::new(Some(exercise)));

    request.await.assert_ok();

    receive.try_recv()?
}
