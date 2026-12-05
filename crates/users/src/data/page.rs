//! Streaming access to a page of users.

use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use laravel::stream::{BoxStream, Stream};

use super::UserData;

/// A stream of active accounts in ascending ID order.
///
/// The total is counted when the page is opened. Rows are read when the
/// stream is polled, so changes since the count can affect the result.
/// Drop the page to release its borrow of the caller's transaction.
pub struct UsersPage<'tx> {
    /// Rows remaining to be read from this page.
    pub(crate) rows: BoxStream<'tx, laravel::Result<UserData>>,

    /// Requested page number after clamping it to the supported range.
    pub(crate) current_page: u64,

    /// Maximum number of rows the repository returns on one page.
    pub(crate) per_page: u64,

    /// Total number of active accounts when the page was requested.
    pub(crate) total: u64,
}

impl UsersPage<'_> {
    /// Returns the 1-based page number.
    pub const fn current_page(&self) -> u64 {
        self.current_page
    }

    /// Returns the maximum number of users per page.
    pub const fn per_page(&self) -> u64 {
        self.per_page
    }

    /// Returns the number of active accounts counted across all pages.
    pub const fn total(&self) -> u64 {
        self.total
    }
}

impl Stream for UsersPage<'_> {
    type Item = laravel::Result<UserData>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rows.as_mut().poll_next(cx)
    }
}

impl fmt::Debug for UsersPage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsersPage")
            .field("current_page", &self.current_page)
            .field("per_page", &self.per_page)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}
