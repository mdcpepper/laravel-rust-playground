//! Artisan commands and their schedule.

mod inspire;

use laravel::schedule::{self, Schedule};

/// Runs the quote command once an hour.
#[schedule::tasks]
fn schedule(schedule: &mut Schedule) {
    schedule.command("inspire").hourly();
}
