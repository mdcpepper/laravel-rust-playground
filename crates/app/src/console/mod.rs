//! Scheduled invitation email delivery.
//!
//! Run `schedule:run` every minute, or use `just laravel schedule:work`
//! from the workspace root during development. The scheduler sends due
//! emails in its own process. A queue worker alone will leave them pending.

use laravel::schedule::{self, Schedule};

use users::invitations::deliver_pending;

/// Schedules one [delivery batch](users::invitations::deliver_pending) per minute.
#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule
        .call(deliver_pending)
        .name("Deliver account invitations")
        .every_minute();
}
