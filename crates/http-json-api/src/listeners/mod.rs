//! Listeners for application events.

use laravel::event::{Event, listener};

use crate::events::ExampleEvent;

/// Logs the identifier carried by an example event.
#[listener]
pub async fn handle_example(event: Event<ExampleEvent>) {
    tracing::info!(id = event.id, "Example event received");
}
