//! Organisation details visible to a current account.

use kernel::{TenancyId, TenantId};

/// A current period of access and the organisation it belongs to.
#[derive(Debug)]
pub struct TenancyData {
    /// Identifies this particular period of access.
    pub id: TenancyId,

    /// Identifies the organisation across successive periods of access.
    pub tenant_id: TenantId,

    /// Display names can repeat across organisations.
    pub name: String,
}

/// Current tenancies streamed in tenant ID order on the caller's transaction.
pub type TenanciesPage<'tx> = kernel::pagination::Page<'tx, TenancyData>;
