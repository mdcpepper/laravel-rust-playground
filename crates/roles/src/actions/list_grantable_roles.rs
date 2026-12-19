//! Role choices available to an authenticated grantor.

use std::future;

use laravel::{db::Transaction, str::Ulid};

use crate::{
    GrantRoles, Permit, Policy, ReadPermit, UserPermissions,
    data::RolesPage,
    repository::{DatabaseRoleCatalog, RoleCatalogRepository},
};

/// Authority to read one page of the authenticated grantor's own choices.
#[derive(Debug)]
pub struct ListGrantableRoles {
    /// The verified account whose direct grants determine eligibility.
    pub(crate) actor_id: Ulid,

    /// The approved page of distinct choices.
    pub(crate) page: u64,
}

impl Policy for ListGrantableRoles {
    type Requires = GrantRoles;
    type Input = u64;
    type Target = Self;

    fn authorize_target(actor: &UserPermissions, page: u64) -> impl Future<Output = laravel::Result<Self>> + Send {
        future::ready(Ok(Self {
            actor_id: actor.id(),
            page: kernel::pagination::page_number(page),
        }))
    }
}

/// Lists the roles that the approved actor may grant.
#[derive(Debug, Default)]
pub(crate) struct ListGrantableRolesAction<R = DatabaseRoleCatalog> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RoleCatalogRepository> ListGrantableRolesAction<R> {
    /// Rechecks grant authority in the transaction used to read the choices.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost grant authority or a storage error.
    pub(crate) async fn execute<'tx>(
        &self,
        permit: &Permit<ListGrantableRoles>,
        tx: &'tx mut Transaction<'_>,
    ) -> laravel::Result<RolesPage<'tx>> {
        let read = ReadPermit::check(permit, tx).await?;

        self.repository.grantable_roles(read).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, stream::iter, testing::prelude::*};
    use mockall::predicate::eq;

    use crate::{
        GrantRoles,
        data::RolesPage,
        permit::ResolvePermissionsAction,
        repository::{MockRoleCatalogRepository, MockRolesRepository},
        testing::{TestAccount, allow_role_grants, mock_roles_app},
    };

    use super::ListGrantableRolesAction;

    /// Only the authenticated grantor's page is opened, and a read error discloses no count.
    #[laravel::test(app = mock_roles_app)]
    async fn grantable_roles_bind_the_actor_and_page_before_streaming(app: Application) -> laravel::Result<()> {
        let actor = TestAccount::persist().await?;
        allow_role_grants("reviewers").await?;
        db::table("user_roles")
            .insert(db::values! { user_id: actor.id, role: "reviewers" })
            .await?;

        let mut permissions = MockRolesRepository::new();
        permissions
            .expect_permissions()
            .once()
            .return_once(|_, _| Ok(vec![GrantRoles::PERMISSION]));
        app.swap(ResolvePermissionsAction {
            repository: permissions,
        });

        let mut repository = MockRoleCatalogRepository::new();
        repository
            .expect_choices()
            .with(eq(actor.id), eq(2))
            .once()
            .return_once(|_, _| {
                Ok(RolesPage::paginate(2, 16, |_, _| {
                    iter([Err(laravel::Error::msg("choice read failed"))])
                }))
            });
        app.swap(ListGrantableRolesAction { repository });

        app.get("/api/roles/grantable?page=2")
            .acting_as(&actor)
            .await
            .assert_status(500)
            .assert_json_missing_path("data")
            .assert_json_missing_path("total");

        Ok(())
    }
}
