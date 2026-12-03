//! Application operations for the user directory.

use laravel::db::AnyTransaction;
use roles::Permit;

use crate::{ListUsers, UsersPage, repository::Repository};

#[cfg(test)]
use crate::repository::MockUsersRepository;

/// Provides authorized reads of the user directory.
#[derive(Debug, Default)]
pub struct UsersService {
    /// Storage for the user directory.
    repository: Repository,
}

impl UsersService {
    /// Counts the directory and returns a stream of up to 15 users in ascending ID order.
    /// Checks `users.list` once before counting. An open page can finish after revocation.
    /// Page numbers start at 1. Drop the page to use the transaction for another query.
    ///
    /// ```no_run
    /// # use laravel::db::AnyTransaction;
    /// # use roles::ActingUser;
    /// # use users::{ListUsers, User, UsersService};
    /// # async fn read(actor: &ActingUser<User>, service: &UsersService, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// let permit = actor.permit::<ListUsers>(ListUsers { page: 2 }).await?;
    /// let page = service.list_users(&permit, tx).await?;
    /// assert_eq!(page.current_page(), 2);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The service requires a `ListUsers` permit.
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
    /// A role-grant permit cannot authorize a user listing.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{GrantRoles, Permit};
    /// # use users::UsersService;
    /// # async fn read(service: &UsersService, grant: &Permit<GrantRoles>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.list_users(grant, tx).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 if the account has lost `users.list`, or an error if the check or count fails.
    /// Reading a row can fail when the page is polled.
    pub async fn list_users<'tx>(
        &self,
        permit: &Permit<ListUsers>,
        tx: &'tx mut AnyTransaction<'_>,
    ) -> laravel::Result<UsersPage<'tx>> {
        ListUsers::PERMISSION.require_in(tx, permit.actor_id).await?;
        self.repository.list(permit, tx).await
    }

    /// Serves the supplied page once when its page number is requested.
    #[cfg(test)]
    pub(crate) fn with_page(page: UsersPage<'static>) -> Self {
        let mut repository = MockUsersRepository::new();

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

    use roles::testing::acting_user;

    use crate::{
        ListUsers, User,
        testing::{assign_reader, users_app},
    };

    use super::UsersService;

    /// Reads the second page directly from the service after filling the first page.
    #[laravel::test(app = users_app)]
    async fn the_users_service_lists_accounts_without_an_http_request(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;

        assign_reader(&reader).await?;

        let permit = acting_user(reader.clone())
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

        let (user, permit) = tx
            .scope(async |_| {
                let user = User::factory().create().await?;

                assign_reader(&user).await?;

                let permit = acting_user(user.clone())
                    .permit::<ListUsers>(ListUsers { page: 1 })
                    .await?;

                Ok((user, permit))
            })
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
        let reader = User::factory().create().await?;

        assign_reader(&reader).await?;

        let reader_id = reader.id;

        let permit = acting_user(reader).permit::<ListUsers>(ListUsers { page: 1 }).await?;

        let original = User::factory().create().await?;

        let service = app.resolve::<UsersService>().await;

        db::transaction(async |tx| {
            let page = service.list_users(&permit, tx).await?;

            assert_eq!(page.total(), 2);

            original.delete().await?;

            let replacement = User::factory().create().await?;

            let mut expected = [reader_id, replacement.id];

            expected.sort_unstable();

            let ids: Vec<_> = page.map_ok(|user| user.id).try_collect().await?;

            assert_eq!(ids, expected);

            Ok(())
        })
        .await
    }

    /// Checks that zero selects the first page and an oversized page keeps the directory total.
    #[laravel::test(app = users_app)]
    async fn out_of_range_page_numbers_keep_the_directory_pagination_bounds(app: Application) -> laravel::Result<()> {
        let user = User::factory().create().await?;

        assign_reader(&user).await?;

        let actor = acting_user(user.clone());
        let service = app.resolve::<UsersService>().await;

        let first_page = actor.permit::<ListUsers>(ListUsers { page: 0 }).await?;
        let past_end_permit = actor.permit::<ListUsers>(ListUsers { page: u64::MAX }).await?;

        let mut tx = db::begin().await?;
        let mut first = service.list_users(&first_page, &mut tx).await?;

        assert_eq!(first.current_page(), 1);
        assert_eq!(first.try_next().await?.map(|row| row.id), Some(user.id));

        drop(first);

        let mut past_end = service.list_users(&past_end_permit, &mut tx).await?;

        assert_eq!(past_end.current_page(), u64::from(u32::MAX));
        assert_eq!(past_end.total(), 1);

        assert!(
            past_end.try_next().await?.is_none(),
            "expected an empty page past the end"
        );

        Ok(())
    }
}
