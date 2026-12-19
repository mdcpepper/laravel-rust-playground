//! `OpenAPI` schemas for Laravel's JSON paginator.

/// JSON representation of Laravel's paginator.
#[derive(Debug, utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "Laravel serializes the paginator; this type describes its wire format"
)]
pub struct PageSchema<R> {
    /// Requested page number.
    current_page: u64,

    /// Resources on this page.
    data: Vec<R>,

    /// URL of the first page.
    first_page_url: String,

    /// One-based position of the first result, or null for an empty page.
    #[schema(required)]
    from: Option<u64>,

    /// Number of the last page.
    last_page: u64,

    /// URL of the last page.
    last_page_url: String,

    /// Navigation entries for the current page window.
    links: Vec<PageLink>,

    /// URL of the next page, if any.
    #[schema(required)]
    next_page_url: Option<String>,

    /// Base URL of the listing.
    path: String,

    /// Maximum number of resources per page.
    per_page: u64,

    /// URL of the previous page, if any.
    #[schema(required)]
    prev_page_url: Option<String>,

    /// One-based position of the final result on the page.
    #[schema(required)]
    to: Option<u64>,

    /// Number of matching resources across all pages.
    total: u64,
}

/// One entry in the framework paginator’s navigation links.
#[derive(Debug, utoipa::ToSchema)]
#[expect(
    dead_code,
    reason = "Laravel serializes the paginator; this type describes its wire format"
)]
struct PageLink {
    /// Destination, or null for a disabled link.
    #[schema(required)]
    url: Option<String>,

    /// Display text.
    label: String,

    /// Target page number. Omitted for gaps.
    page: Option<u64>,

    /// Whether this entry marks the current page.
    active: bool,
}
