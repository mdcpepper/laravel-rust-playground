//! Roleless tenant fixtures written by the test database owner.

use laravel::{
    db,
    str::{Ulid, ulid},
};

use kernel::{TenancyId, TenantId};

/// A persisted organisation with no implicit grants or tenancies.
#[derive(Debug)]
pub struct Tenant {
    /// The organisation's identity, independent of its display name.
    pub id: TenantId,
}

impl Tenant {
    /// Creates an organisation with the given display name.
    ///
    /// # Errors
    ///
    /// Returns a database error if insertion fails.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for a ULID.
    pub async fn create(name: &str) -> laravel::Result<Self> {
        let id = ulid();
        let now = laravel::now().timestamp();

        db::table("tenants")
            .insert(db::values! { id: id, name: name, created_at: now, updated_at: now })
            .await?;

        Ok(Self { id: id.into() })
    }

    /// Starts a fresh period of access without assigning any roles.
    ///
    /// # Errors
    ///
    /// Returns a database error, including a duplicate live tenancy.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for a ULID.
    pub async fn join(&self, user_id: Ulid) -> laravel::Result<TenancyId> {
        let id = ulid();
        let now = laravel::now().timestamp();

        db::table("tenancies")
            .insert(db::values! {
                id: id, tenant_id: self.id.to_string(), user_id: user_id, created_at: now, updated_at: now,
            })
            .await?;

        Ok(id.into())
    }

    /// Ends the given period of access in this organisation.
    ///
    /// # Errors
    ///
    /// Returns a database error if the timestamp cannot be recorded.
    pub async fn end(&self, tenancy: TenancyId) -> laravel::Result<()> {
        let now = laravel::now().timestamp();

        db::table("tenancies")
            .filter(db::col("tenant_id").eq(self.id.to_string()))
            .filter(db::col("id").eq(tenancy.to_string()))
            .update(db::values! { ended_at: now, updated_at: now })
            .await?;

        Ok(())
    }
}
