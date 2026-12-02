//! Application operations for the user directory.

use laravel::db::AnyTransaction;
use roles::Permit;

use crate::{ListUsers, UsersPage, repository::Repository};

/// Provides authorized reads of the user directory.
#[derive(Debug, Default)]
pub struct UsersService {
    /// Storage for the user directory.
    repository: Repository,
}

impl UsersService {
    /// Counts the directory and returns a stream of up to 15 users in ascending ID order.
    /// Page numbers start at 1. Drop the page to use the transaction for another query.
    ///
    /// Calling the service without a directory permit fails to compile.
    ///
    /// ```compile_fail,E0061
    /// # use laravel::db::AnyTransaction;
    /// # use users::UsersService;
    /// # async fn read(service: &UsersService, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.list_users(tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A permit for either individual requirement is insufficient.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{IsStaff, Permit};
    /// # use users::UsersService;
    /// # async fn read(service: &UsersService, staff: &Permit<IsStaff>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.list_users(staff, tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{CanListUsers, Permit};
    /// # use users::UsersService;
    /// # async fn read(service: &UsersService, grant: &Permit<CanListUsers>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.list_users(grant, tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if counting fails. Reading a row can fail when the page is polled.
    pub async fn list_users<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        self.repository.list(permit, tx).await
    }

    /// Serves the supplied page once when its page number is requested.
    #[cfg(test)]
    pub(crate) fn with_page(page: UsersPage<'static>) -> Self {
        let mut repository = crate::repository::MockUsersRepository::new();
        repository
            .expect_page()
            .with(mockall::predicate::eq(page.current_page()))
            .once()
            .return_once(move |_| Ok(page));

        Self {
            repository: Repository::Mock(repository),
        }
    }
}

/// Exercises directory ordering, lazy row reads, and pagination bounds.
#[cfg(test)]
mod tests {
    use laravel::{db, stream::TryStreamExt, testing::prelude::*};
    use roles::{Role, testing::request_user};

    use crate::{ListUsers, User, testing::users_app};

    use super::UsersService;

    /// Reads the second page directly from the service after filling the first page.
    #[laravel::test(app = users_app)]
    async fn the_users_service_lists_accounts_without_an_http_request(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;

        let permit = request_user(reader.clone(), vec![Role::Staff, Role::Manager])
            .permit::<ListUsers>(ListUsers { page: 2 })
            .await?;

        let mut users = User::factory().count(16).create().await?;

        users.push(reader);
        users.sort_by_key(|user| user.id);

        let service = app.resolve::<UsersService>().await;

        let mut tx = db::begin().await?;
        let mut page = service.list_users(&permit, &mut tx).await?;

        assert_eq!(page.current_page(), 2);
        assert_eq!(page.per_page(), 15);
        assert_eq!(page.total(), 17);

        let mut accounts = Vec::new();

        while let Some(user) = page.try_next().await? {
            accounts.push((user.id, String::from(user.name), String::from(user.email)));
        }

        let expected: Vec<_> = users
            .into_iter()
            .skip(15)
            .map(|user| (user.id, user.name, user.email))
            .collect();

        assert_eq!(accounts, expected);

        Ok(())
    }

    /// Reads a caller's uncommitted account, then checks it disappears on rollback.
    #[laravel::test(app = users_app)]
    async fn directory_count_and_rows_use_the_callers_transaction(app: Application) -> laravel::Result<()> {
        let service = app.resolve::<UsersService>().await;

        let mut tx = db::default_connection()?.outside_transaction().begin().await?;

        let user = tx.scope(async |_| User::factory().create().await).await?;

        let permit = request_user(user.clone(), vec![Role::Staff, Role::Manager])
            .permit::<ListUsers>(ListUsers { page: 1 })
            .await?;

        let page = service.list_users(&permit, &mut tx).await?;
        assert_eq!(page.total(), 1);

        let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;
        assert_eq!(ids, [user.id]);

        tx.rollback().await?;

        app.assert_model_missing(&user).await;

        Ok(())
    }

    /// Replaces an account after opening the page and expects the stream to yield its replacement.
    #[laravel::test(app = users_app)]
    async fn directory_rows_are_read_when_the_page_is_polled(app: Application) -> laravel::Result<()> {
        let original = User::factory().create().await?;

        let permit = request_user(original.clone(), vec![Role::Staff, Role::Manager])
            .permit::<ListUsers>(ListUsers { page: 1 })
            .await?;

        let service = app.resolve::<UsersService>().await;

        db::transaction(async |tx| {
            let mut page = service.list_users(&permit, tx).await?;
            assert_eq!(page.total(), 1);

            original.delete().await?;

            let replacement = User::factory().create().await?;

            assert_eq!(page.try_next().await?.map(|user| user.id), Some(replacement.id));
            assert!(page.try_next().await?.is_none(), "expected only the replacement user");

            Ok(())
        })
        .await
    }

    /// Checks that zero selects the first page and an oversized page keeps the directory total.
    #[laravel::test(app = users_app)]
    async fn out_of_range_page_numbers_keep_the_directory_pagination_bounds(app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;
        let actor = request_user(user.clone(), vec![Role::Staff, Role::Manager]);
        let service = app.resolve::<UsersService>().await;

        let mut tx = db::begin().await?;
        let permit = actor.permit::<ListUsers>(ListUsers { page: 0 }).await?;
        let mut first = service.list_users(&permit, &mut tx).await?;

        assert_eq!(permit.target().page, 1);
        assert_eq!(first.current_page(), permit.target().page);
        assert_eq!(first.try_next().await?.map(|row| row.id), Some(user.id));

        drop(first);

        let permit = actor.permit::<ListUsers>(ListUsers { page: u64::MAX }).await?;
        let mut past_end = service.list_users(&permit, &mut tx).await?;

        assert_eq!(permit.target().page, u64::from(u32::MAX));
        assert_eq!(past_end.current_page(), permit.target().page);
        assert_eq!(past_end.total(), 1);

        assert!(
            past_end.try_next().await?.is_none(),
            "expected an empty page past the end"
        );

        Ok(())
    }
}
