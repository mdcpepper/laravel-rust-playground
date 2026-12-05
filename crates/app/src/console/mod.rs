//! Operational tasks for the JSON API.

use laravel::schedule::{self, Schedule};

use users::invitations::deliver_pending;

/// Checks for queued invitation emails once a minute.
#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule
        .call(deliver_pending)
        .name("Deliver account invitations")
        .every_minute();
}
