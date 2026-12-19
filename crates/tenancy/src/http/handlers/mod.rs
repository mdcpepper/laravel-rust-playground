//! Discover the signed-in account's current tenancies.

pub(crate) mod list;

/// Discovery route registered for the host's guard identity.
pub type Tenancies<U> = list::Tenancies<U, crate::actions::DiscoverTenanciesAction>;

/// `OpenAPI` operations and schemas contributed by the tenancy package.
#[derive(Debug, utoipa::OpenApi)]
#[openapi(paths(list::operations::index))]
pub struct TenancyApi;
