//! Authenticated requests for tests that compose actions directly.

use std::{
    pin::Pin,
    sync::{Mutex, mpsc::sync_channel},
};

use laravel::{Application, container::Inject, routing::Router, testing::MakesHttpRequests};
use roles::ActingUser;

use super::User;

/// One action invocation, invoked by the authenticated test handler.
type Exercise = Box<dyn FnOnce(ActingUser<User>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Runs the installed exercise inside the HTTP request that authenticated its actor.
pub(crate) fn routes(route: &mut Router) {
    route
        .get(
            "/test/actor",
            async |actor: ActingUser<User>, exercise: Inject<Mutex<Option<Exercise>>>| -> laravel::Result<()> {
                let run = exercise
                    .lock()
                    .map_err(|_poisoned| laravel::Error::msg("Exercise lock poisoned"))?
                    .take()
                    .ok_or_else(|| laravel::Error::msg("Missing actor exercise"))?;

                run(actor).await;

                Ok(())
            },
        )
        .middleware(roles::api_credentials::<User>());
}

/// Sends a request as the user and returns the result of its action calls.
pub(crate) async fn with_actor<T: Send + 'static, F: Future<Output = laravel::Result<T>> + Send + 'static>(
    app: &Application,
    user: &User,
    run: impl FnOnce(Application, ActingUser<User>) -> F + Send + 'static,
) -> laravel::Result<T> {
    let (send, receive) = sync_channel(1);

    let host = app.clone();

    let exercise: Exercise = Box::new(move |actor| {
        Box::pin(async move {
            let _sent = send.send(run(host, actor).await);
        })
    });

    app.swap(Mutex::new(Some(exercise)));

    app.get("/api/test/actor").acting_as(user).await.assert_ok();

    receive.try_recv()?
}
