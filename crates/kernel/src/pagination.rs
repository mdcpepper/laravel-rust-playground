//! Stream one page of rows while borrowing the caller's transaction.
//!
//! Supply a query in [`Page::paginate`] or an ordered iterator in [`Page::from_items`].
//! To override the page size, pass [`PageOptions`] to [`Page::paginate_with`] or
//! [`Page::from_items_with`].
//! Map each row to a public resource with [`Page::into_json`] and use [`PageSchema`]
//! with the same resource type in `OpenAPI`.

mod schema;
pub use schema::PageSchema;

use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use laravel::{
    http::Json,
    pagination::Paginator,
    stream::{BoxStream, Stream, StreamExt, TryStreamExt, empty},
};

/// Standard number of items per page.
pub const DEFAULT_PER_PAGE: u64 = 15;

/// Settings for one listing. A page number alone uses [`DEFAULT_PER_PAGE`].
///
/// ```
/// use kernel::pagination::{Page, PageOptions};
///
/// let options = PageOptions::from(2).per_page(25);
/// let page = Page::from_items_with(options, 0..80_usize);
/// assert_eq!(page.per_page(), 25);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PageOptions {
    /// One-based page number.
    page: u64,

    /// Maximum rows per page.
    per_page: u64,
}

impl PageOptions {
    /// Returns the row limit and zero-based offset for queries that also return the total.
    pub fn limit_offset(self) -> (u64, u64) {
        let offset = (page_number(self.page) - 1).saturating_mul(self.per_page);

        (self.per_page, offset)
    }

    /// Overrides the page size for this listing, with a minimum of one row.
    #[must_use]
    pub fn per_page(mut self, size: u64) -> Self {
        self.per_page = size.max(1);
        self
    }
}

impl From<u64> for PageOptions {
    fn from(page: u64) -> Self {
        Self {
            page,
            per_page: DEFAULT_PER_PAGE,
        }
    }
}

/// Applies Laravel's page bounds to direct callers before a permit binds the page.
pub fn page_number(requested: u64) -> u64 {
    requested.clamp(1, u64::from(u32::MAX))
}

/// A fallible stream with the count recorded when the page was opened.
///
/// Rows are read when the stream is polled, so changes since the count
/// can affect the result.
/// Drop the page to release its borrow of the caller's transaction.
pub struct Page<'tx, T> {
    /// Rows remaining to be read from this page.
    rows: BoxStream<'tx, laravel::Result<T>>,

    /// Requested page number after clamping it to the supported range.
    number: u64,

    /// Maximum number of rows the repository returns on one page.
    size: u64,

    /// Total number of matching rows when the page was requested.
    total: u64,
}

impl<'tx, T> Page<'tx, T> {
    /// Pages an ordered iterator using the default page size.
    pub fn from_items(page: u64, items: impl ExactSizeIterator<Item = T> + Send + 'tx) -> Self
    where
        T: Send + 'tx,
    {
        Self::from_items_with(page.into(), items)
    }

    /// Pages an ordered iterator with custom options, using its remaining length as the total.
    pub fn from_items_with(options: PageOptions, items: impl ExactSizeIterator<Item = T> + Send + 'tx) -> Self
    where
        T: Send + 'tx,
    {
        Self::paginate_with(options, items.len() as u64, |limit, offset| {
            let offset = usize::try_from(offset).unwrap_or(usize::MAX);
            let limit = usize::try_from(limit).unwrap_or(usize::MAX);

            laravel::stream::iter(items.skip(offset).take(limit).map(Ok))
        })
    }

    /// Opens a page of rows in stable order using the default page size.
    pub fn paginate<S>(page: u64, total: u64, rows: impl FnOnce(u64, u64) -> S) -> Self
    where
        T: Send + 'tx,
        S: Stream<Item = laravel::Result<T>> + Send + 'tx,
    {
        Self::paginate_with(page.into(), total, rows)
    }

    /// Opens a page with custom options and a source of rows in stable order.
    /// The source receives the limit (at least one) and zero-based offset for its
    /// query. It is never opened when the offset falls outside the count.
    pub fn paginate_with<S>(options: PageOptions, total: u64, rows: impl FnOnce(u64, u64) -> S) -> Self
    where
        T: Send + 'tx,
        S: Stream<Item = laravel::Result<T>> + Send + 'tx,
    {
        let current_page = page_number(options.page);
        let (per_page, offset) = options.limit_offset();

        let rows = if offset < total {
            rows(per_page, offset).boxed()
        } else {
            empty().boxed()
        };

        Self {
            rows,
            number: current_page,
            size: per_page,
            total,
        }
    }

    /// Returns the 1-based page number.
    pub const fn current_page(&self) -> u64 {
        self.number
    }

    /// Returns the maximum number of rows per page.
    pub const fn per_page(&self) -> u64 {
        self.size
    }

    /// Returns the number of matching rows counted across all pages.
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// Maps the remaining rows to public resources and builds Laravel's JSON paginator.
    /// Call this inside the transaction before reading any rows from the page.
    ///
    /// # Errors
    ///
    /// Returns the first row error without producing a partial response.
    pub async fn into_json<R>(self, resource: impl FnMut(T) -> R) -> laravel::Result<Json<Paginator<R>>> {
        let items = self.rows.map_ok(resource).try_collect().await?;

        Ok(Json(Paginator::new(items, self.total, self.size, self.number)))
    }
}

impl<T> Stream for Page<'_, T> {
    type Item = laravel::Result<T>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rows.as_mut().poll_next(cx)
    }
}

impl<T> fmt::Debug for Page<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Page")
            .field("current_page", &self.number)
            .field("per_page", &self.size)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}
