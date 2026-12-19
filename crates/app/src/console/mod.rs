//! Operator instructions for role management and scheduled invitation delivery.
//!
//! See [tenant provisioning](tenancy) for the operator-only `tenants:create`
//! command. The account-based command below does not grant local tenant roles.
//!
//! # Bootstrap or recover account-based role management
//!
//! Registration grants no roles, even to the first account. **Restrict access
//! to `roles:bootstrap` and its database credentials to trusted operators.**
//! The command bypasses the API's assignment checks. An account with `roles.manage`
//! can edit any role, including one it holds. There is no HTTP bootstrap endpoint.
//!
//! ## Verify the account
//!
//! Confirm the target environment and the recipient's identity through a
//! trusted channel. Ask for the account ULID returned as `id` by
//! `POST /api/register`. To look up or cross-check the ID in the target
//! database, run this in `psql` with the email as stored.
//!
//! ```sql
//! \prompt 'Account email: ' email
//! SELECT id, name, email FROM active_users WHERE email = :'email';
//! ```
//!
//! The view excludes pending invitees. An unverified registrant is eligible,
//! so an email match alone is insufficient. Confirm that the intended
//! recipient controls this specific account before copying its full ID.
//!
//! ## Create and assign the role
//!
//! From the workspace root, supply the verified ULID, an unused permanent
//! role key and a display name. Choose both role fields yourself.
//!
//! ```sh
//! cargo run -p app -- roles:bootstrap -- "$ACCOUNT_ULID" "$NEW_ROLE_KEY" "$DISPLAY_NAME"
//! ```
//!
//! The key starts with an ASCII letter or digit and may also contain dots,
//! hyphens and underscores. The name must be nonblank and free of control
//! characters. Both fields allow up to 255 characters.
//!
//! The command locks the account, creates the role and assigns it in one
//! transaction. A missing or ineligible account, invalid input, a key
//! collision or a write failure causes a nonzero exit with no changes.
//!
//! ## Verify the assignment
//!
//! Check the reported account ID and role key. In `psql`, confirm that
//! the new key appears among this account's assignments.
//!
//! ```sql
//! \prompt 'Account ULID: ' account
//! SELECT role FROM user_roles WHERE user_id = :'account';
//! ```
//!
//! The recipient can sign in through `POST /api/sessions` on the
//! [default host](crate::configure) and use the returned cookie to check
//! `GET /api/roles`. An existing session sees the new assignment immediately.
//!
//! The new role has only `roles.manage` and no grant rules. Other assignments
//! and policy remain intact. Listing users, inviting users and granting roles
//! require separate permissions. The recipient can add these permissions to a role
//! through `PATCH /api/roles/{role}`.
//!
//! If no account retains `roles.manage`, repeat the command with a fresh key.
//! The command never modifies or reuses an existing role.
//!
//! # Schedule invitation email delivery
//!
//! Run `schedule:run` every minute with the [worker login](crate::config), or use `just worker`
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
