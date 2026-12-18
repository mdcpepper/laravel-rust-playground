//! Only the checked queries in the two writer methods are approved.

use laravel::time::Timestamp;

use crate::facade::*;

/// Stand-in for the invitation writer holding the transaction.
pub struct InvitationAcceptance;

impl InvitationAcceptance {
    /// Lock the pending account, then try an unapproved direct query.
    pub async fn prepare(ledger: &mut Transaction<'_>, token: &[u8], now: Timestamp) {
        let _ = checked!(ledger, "../../crates/users/database/queries/lock_invited_account.sql", token, now; scalar<String>).await;

        #[cfg(feature = "violations")]
        let _ = ledger.query("SELECT * FROM users");
    }

    /// Activate the account in the writer's transaction.
    pub async fn activate(ledger: &mut Transaction<'_>, token: &[u8], now: Timestamp) {
        let _ = checked!(
            ledger,
            "../../crates/users/database/queries/accept_invitation.sql",
            token,
            now,
            "password",
            "id"
        )
        .await;
    }

    /// A neighboring method cannot use checked queries.
    #[cfg(feature = "violations")]
    pub fn bypass(ledger: &mut Transaction<'_>) {
        let _ = checked!(
            ledger,
            "../../crates/roles/database/queries/rename_role.sql",
            "staff",
            "Staff"
        );
    }
}
