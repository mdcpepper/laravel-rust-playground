//! Authenticated actors for tests that call the users service directly.

use std::sync::mpsc::{SyncSender, sync_channel};

use laravel::{Application, container::Inject, routing::Router, testing::MakesHttpRequests};
use roles::ActingUser;

use super::User;

/// Returns the account authenticated by the test request to the calling service test.
pub(crate) fn routes(route: &mut Router) {
    route.get(
        "/test/actor",
        async |actor: ActingUser<User>, sender: Inject<SyncSender<ActingUser<User>>>| -> laravel::Result<()> {
            sender.send(actor)?;
            Ok(())
        },
    );
}

/// Obtains an actor through the same authentication extractor used by application handlers.
pub(crate) async fn acting_user(app: &Application, user: &User) -> laravel::Result<ActingUser<User>> {
    let (send, receive) = sync_channel::<ActingUser<User>>(1);
    app.swap(send);
    app.get("/test/actor").acting_as(user).await.assert_ok();
    Ok(receive.try_recv()?)
}
