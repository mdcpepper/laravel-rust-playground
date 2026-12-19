//! Account discovery runs before the browser selects a tenant.

use laravel::{
    db::{Json, Transaction},
    stream::iter,
};

use kernel::{UserId, database::postgres_transaction, pagination::PageOptions};

use crate::data::{TenanciesPage, TenancyData};

/// Reads current access for one authenticated account.
pub trait TenancyRepository: Send + Sync + 'static {
    /// Returns the account's current tenancies in tenant ID order.
    ///
    /// # Errors
    ///
    /// Returns a storage or row decoding error.
    fn discover<'tx>(
        &self,
        tx: &'tx mut Transaction<'_>,
        account: UserId,
        page: u64,
    ) -> impl Future<Output = laravel::Result<TenanciesPage<'tx>>> + Send;
}

/// Uses the restricted PostgreSQL lookup on the caller's transaction.
#[derive(Debug, Default)]
pub struct DatabaseTenancyRepository;

impl TenancyRepository for DatabaseTenancyRepository {
    async fn discover<'tx>(
        &self,
        tx: &'tx mut Transaction<'_>,
        account: UserId,
        page: u64,
    ) -> laravel::Result<TenanciesPage<'tx>> {
        let options = PageOptions::from(page);
        let (limit, offset) = options.limit_offset();
        let limit = i64::try_from(limit)?;
        let offset = i64::try_from(offset)?;

        let result = kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/discover_tenancies.sql",
            account.to_string(),
            limit,
            offset;
            select_one_as {
                total: Option<i64>,
                entries: Option<Json<Vec<TenancyRow>>>,
            }
        )
        .await?
        .ok_or_else(|| laravel::Error::msg("Expected a page from discover_tenancies"))?;

        let (Some(total), Some(Json(entries))) = (result.total, result.entries) else {
            return Err(laravel::Error::msg("Incomplete tenancy page"));
        };

        Ok(TenanciesPage::paginate_with(options, u64::try_from(total)?, |_, _| {
            iter(entries.into_iter().map(TenancyData::try_from))
        }))
    }
}

/// A single row in the procedure's ordered JSON array.
#[derive(serde::Deserialize)]
struct TenancyRow {
    /// The current period of access.
    id: String,

    /// Organisation available for selection.
    tenant_id: String,

    /// Organisation display name.
    name: String,
}

impl TryFrom<TenancyRow> for TenancyData {
    type Error = laravel::Error;

    fn try_from(row: TenancyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.id.parse().map_err(laravel::Error::msg)?,
            tenant_id: row.tenant_id.parse().map_err(laravel::Error::msg)?,
            name: row.name,
        })
    }
}
