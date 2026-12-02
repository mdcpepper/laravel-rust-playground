use laravel::pagination::Paginator;

use super::UserData;

/// One page of the user directory. Consuming it yields the users in directory order.
#[derive(Debug)]
pub struct UsersPage {
    pub(crate) paginator: Paginator<UserData>,
}

impl UsersPage {
    /// Borrows the users on this page.
    pub fn items(&self) -> &[UserData] {
        self.paginator.items()
    }

    /// Returns the 1-based page number.
    pub const fn current_page(&self) -> u64 {
        self.paginator.current_page()
    }

    /// Returns the maximum number of users per page.
    pub const fn per_page(&self) -> u64 {
        self.paginator.per_page()
    }

    /// Returns the number of users across all pages.
    pub const fn total(&self) -> u64 {
        self.paginator.total()
    }
}

impl IntoIterator for UsersPage {
    type Item = UserData;
    type IntoIter = std::vec::IntoIter<UserData>;

    fn into_iter(self) -> Self::IntoIter {
        self.paginator.into_items().into_iter()
    }
}
