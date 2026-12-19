//! Lists runtime role definitions.

use std::future::ready;

use laravel::db::Transaction;

use crate::{
    ManageRoles, Permit, Policy, ReadPermit, UserPermissions,
    data::RolesPage,
    repository::{DatabaseRoleCatalog, RoleCatalogRepository},
};

/// Binds management authority to the requested page of the catalog.
#[derive(Debug)]
pub struct ListRoles;

impl Policy for ListRoles {
    type Requires = ManageRoles;
    type Input = u64;
    type Target = u64;

    fn authorize_target(_: &UserPermissions, page: u64) -> impl Future<Output = laravel::Result<u64>> + Send {
        ready(Ok(kernel::pagination::page_number(page)))
    }
}

/// Lists runtime role definitions.
#[derive(Debug, Default)]
pub(crate) struct ListRolesAction<R = DatabaseRoleCatalog> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RoleCatalogRepository> ListRolesAction<R> {
    /// Rechecks `roles.manage` before counting roles and streaming the approved page.
    ///
    /// # Errors
    ///
    /// Returns 403 when authority was lost, or a catalog or storage error.
    pub(crate) async fn execute<'tx>(
        &self,
        permit: &Permit<ListRoles>,
        tx: &'tx mut Transaction<'_>,
    ) -> laravel::Result<RolesPage<'tx>> {
        let read = ReadPermit::check(permit, tx).await?;

        self.repository.definitions(read).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{stream::iter, testing::prelude::*};

    use kernel::pagination::PageOptions;

    use crate::{
        ManageRoles, RoleKey,
        data::{RoleDefinition, RolesPage},
        permit::ResolvePermissionsAction,
        repository::{MockRoleCatalogRepository, MockRolesRepository},
        testing::{TestAccount, management_account, mock_roles_app},
    };

    use super::ListRolesAction;

    /// Grants management in the request snapshot only.
    fn allow_request(app: &Application) {
        let mut repository = MockRolesRepository::new();
        repository
            .expect_permissions()
            .once()
            .return_once(|_, _| Ok(vec![ManageRoles::PERMISSION]));
        app.swap(ResolvePermissionsAction { repository });
    }

    /// Supplies one page without reading the persisted role definitions.
    fn supply_page(app: &Application, page: RolesPage<'static>) {
        let mut repository = MockRoleCatalogRepository::new();
        repository
            .expect_page()
            .with(mockall::predicate::eq(page.current_page()))
            .once()
            .return_once(move |_| Ok(page));
        app.swap(ListRolesAction { repository });
    }

    /// A role that exists only in the supplied stream.
    fn reviewer() -> RoleDefinition {
        RoleDefinition {
            key: RoleKey::new("external-reviewers"),
            name: "External reviewers".into(),
            permissions: vec![],
            grantable_roles: vec![],
        }
    }

    /// The approved page number selects the mocked rows and total.
    #[laravel::test(app = mock_roles_app)]
    async fn catalog_returns_the_supplied_page(app: Application) -> laravel::Result<()> {
        let actor = management_account().await?;
        allow_request(&app);
        supply_page(
            &app,
            RolesPage::paginate_with(PageOptions::from(2).per_page(2), 3, |_, _| iter([Ok(reviewer())])),
        );

        app.get("/api/roles?page=2")
            .acting_as(&actor)
            .await
            .assert_ok()
            .assert_json_path("per_page", 2)
            .assert_json_path("from", 3)
            .assert_json_path("total", 3)
            .assert_json_path("data.0.key", "external-reviewers");

        Ok(())
    }

    /// A row failure after a successful read must not expose a partial catalog.
    #[laravel::test(app = mock_roles_app)]
    async fn catalog_row_error_fails_the_entire_response(app: Application) -> laravel::Result<()> {
        let actor = management_account().await?;
        allow_request(&app);
        let rows = [Ok(reviewer()), Err(laravel::Error::msg("role read failed"))];
        supply_page(&app, RolesPage::paginate(1, 2, |_, _| iter(rows)));

        app.get("/api/roles")
            .acting_as(&actor)
            .await
            .assert_status(500)
            .assert_json_missing_path("data")
            .assert_json_missing_path("total");

        Ok(())
    }

    /// A request grant alone cannot disclose the catalog when the transaction recheck fails.
    #[laravel::test(app = mock_roles_app)]
    async fn catalog_rechecks_management_before_returning_the_count(app: Application) -> laravel::Result<()> {
        let actor = TestAccount::persist().await?;
        allow_request(&app);

        app.get("/api/roles?page=2")
            .acting_as(&actor)
            .await
            .assert_forbidden()
            .assert_json_missing_path("total")
            .assert_json_missing_path("data");

        Ok(())
    }
}
