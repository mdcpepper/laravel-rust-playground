use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::vec;

use laravel::stream::{BoxStream, Stream};

use super::UserData;
use crate::User;

pub(crate) enum UserRows {
    Cursor(BoxStream<'static, laravel::Result<User>>),
    Empty,

    #[cfg(test)]
    InMemory(vec::IntoIter<laravel::Result<UserData>>),
}

/// A page of the user directory. Poll it to read users in ascending ID order.
pub struct UsersPage {
    pub(crate) rows: UserRows,
    pub(crate) current_page: u64,
    pub(crate) per_page: u64,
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
