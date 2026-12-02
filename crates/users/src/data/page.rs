//! Streaming access to a single page of the user directory.

use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use laravel::stream::{BoxStream, Stream};

use super::UserData;
use crate::User;

/// Source of rows yielded when a directory page is polled.
pub(crate) enum UserRows {
    /// Streams matching accounts from the database in ID order.
    Cursor(BoxStream<'static, laravel::Result<User>>),
    /// Represents a page whose offset is past the available accounts.
    Empty,

    /// Yields preset rows and errors in handler tests.
    #[cfg(test)]
    InMemory(std::vec::IntoIter<laravel::Result<UserData>>),
}

/// A page of the user directory. Poll it to read users in ascending ID order.
pub struct UsersPage {
    /// Rows remaining to be read from this page.
    pub(crate) rows: UserRows,
    /// Requested page number after clamping it to the supported range.
    pub(crate) current_page: u64,
    /// Maximum number of rows the repository returns on one page.
    pub(crate) per_page: u64,
    /// Directory size at the time the page was requested.
    pub(crate) total: u64,
}

impl UsersPage {
    /// Returns the 1-based page number.
    pub const fn current_page(&self) -> u64 {
        self.current_page
    }

    /// Returns the maximum number of users per page.
    pub const fn per_page(&self) -> u64 {
        self.per_page
    }

    /// Returns the number of users across all pages.
    pub const fn total(&self) -> u64 {
        self.total
    }
}

impl Stream for UsersPage {
    type Item = laravel::Result<UserData>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut self.rows {
            UserRows::Cursor(cursor) => cursor.as_mut().poll_next(cx).map_ok(UserData::from),
            UserRows::Empty => Poll::Ready(None),
            #[cfg(test)]
            UserRows::InMemory(rows) => Poll::Ready(rows.next()),
        }
    }
}

impl fmt::Debug for UsersPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsersPage")
            .field("current_page", &self.current_page)
            .field("per_page", &self.per_page)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}
