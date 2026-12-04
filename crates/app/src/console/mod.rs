//! Artisan commands and their schedule.

mod inspire;

use laravel::schedule::{self, Schedule};

/// Schedules the hourly quote and delivery of pending staff invitations.
#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.call(users::invitations::deliver_pending).every_minute();

    schedule.command("inspire").hourly();
}
