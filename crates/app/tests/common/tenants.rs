//! Overlapping organisations for isolation tests.

use test_tenancy::Tenant;

/// Two independent organisations for tests with overlapping accounts.
#[derive(Debug)]
pub struct TwoTenants {
    /// The first organisation.
    pub acme: Tenant,

    /// The second organisation.
    pub globex: Tenant,
}

impl TwoTenants {
    /// Creates both organisations without establishing access.
    ///
    /// # Errors
    ///
    /// Returns a database error if either insertion fails.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply randomness for a ULID.
    pub async fn create() -> laravel::Result<Self> {
        Ok(Self {
            acme: Tenant::create("Acme").await?,
            globex: Tenant::create("Globex").await?,
        })
    }
}
