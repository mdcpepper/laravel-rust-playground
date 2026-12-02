//! Events dispatched by the application.

use laravel::event::Event;

/// Example event recorded by the application's tracing listener.
#[derive(Event)]
pub struct ExampleEvent {
    /// Identifier written to the log when the listener receives this event.
    pub id: u64,
}
