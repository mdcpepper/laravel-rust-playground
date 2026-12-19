//! Public fields of the tenancy discovery response.

use laravel::str::Ulid;
use serde::Serialize;

use crate::data::TenancyData;

/// A period of access that ends when the account leaves.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(description = "Your current membership in one organisation.")]
pub(super) struct TenancyResource {
    /// Tenancy ULID. Rejoining creates a new ID.
    id: Ulid,

    /// Organisation available for selection.
    tenant: TenantResource,
}

/// Public organisation details.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(description = "Identify an organisation by its unique `id`. Display its `name` to users.")]
struct TenantResource {
    /// Tenant ULID for the Tenant-Id header.
    id: Ulid,

    /// Display name, which may be shared by other tenants.
    name: String,
}

impl From<TenancyData> for TenancyResource {
    fn from(row: TenancyData) -> Self {
        Self {
            id: row.id.into(),
            tenant: TenantResource {
                id: row.tenant_id.into(),
                name: row.name,
            },
        }
    }
}
