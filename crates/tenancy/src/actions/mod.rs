//! Tenant provisioning and discovery.

mod provision;

pub(crate) use provision::{ProvisionRequest, ProvisionTenantAction};

use laravel::{auth::Authenticatable, db::Transaction, str::Ulid};

use roles::ActingUser;

use crate::{
    data::TenanciesPage,
    repository::{DatabaseTenancyRepository, TenancyRepository},
};

/// Lists the current browser account's tenancies independently of its grants.
#[derive(Debug, Default)]
pub struct DiscoverTenanciesAction<R = DatabaseTenancyRepository> {
    /// Looks up the account across organisations.
    tenancies: R,
}

impl<R: TenancyRepository> DiscoverTenanciesAction<R> {
    /// Resolves the account from the verified session in this request.
    ///
    /// # Errors
    ///
    /// Returns 403 for a bearer or stale actor and propagates lookup failures.
    pub(crate) async fn execute<'tx, U: Authenticatable<Id = Ulid>>(
        &self,
        actor: &ActingUser<U>,
        page: u64,
        tx: &'tx mut Transaction<'_>,
    ) -> laravel::Result<TenanciesPage<'tx>> {
        self.tenancies.discover(tx, actor.session_account_id()?, page).await
    }
}
