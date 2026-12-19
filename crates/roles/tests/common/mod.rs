//! HTTP test hosts and role management fixtures.

use laravel::{Application, db, foundation::ApplicationBuilder};

use roles::RolesServiceProvider;

pub(super) use test_roles::{TestAccount, allow_role_grants};

/// Uses the roles package's test environment with the fixture account schema.
fn configure() -> ApplicationBuilder {
    test_roles::package_app(
        env!("CARGO_MANIFEST_DIR"),
        RolesServiceProvider::for_user::<TestAccount>(),
    )
}

/// Runs endpoint tests with roles chosen by the test host.
pub(super) fn create() -> Application {
    configure().seed_once(test_roles::seed_roles).create()
}

/// Installs the package without any host-defined roles.
pub(super) fn unseeded_app() -> Application {
    configure().create()
}

/// Installs an extra permission declared by the host, without relying on the users package.
pub(super) fn management_app() -> Application {
    configure()
        .with_config(|config, _| roles::Permission::new("reports.view").register(config))
        .create()
}

/// Adds enough declared keys to push the last built-in permission onto a second page.
pub(super) fn paginated_permissions_app() -> Application {
    configure()
        .with_config(|config, _| {
            for key in [
                "audit.read",
                "audit.write",
                "billing.read",
                "billing.write",
                "files.read",
                "files.write",
                "groups.read",
                "groups.write",
                "notes.read",
                "notes.write",
                "orders.read",
                "orders.write",
                "projects.read",
                "projects.write",
            ] {
                roles::Permission::new(key).register(config);
            }
        })
        .create()
}

/// Gives an account only management authority through a host-defined role.
pub(super) async fn account_with_role_management() -> laravel::Result<TestAccount> {
    let actor = TestAccount::persist().await?;

    db::table("permissions")
        .insert(db::values! { key: "reports.view" })
        .await?;

    db::table("roles")
        .insert(db::values! { key: "curators", name: "Curators" })
        .await?;

    db::table("role_permissions")
        .insert(db::values! { role: "curators", permission: "roles.manage" })
        .await?;

    assign_role(&actor, "curators").await?;

    Ok(actor)
}

/// Commits the supporting grants so a second connection can test their locks.
#[db::seeder]
async fn seed_management_assignment() -> laravel::Result<()> {
    account_with_role_management().await?;

    Ok(())
}

/// A minimal host with a committed `roles.manage` grant visible to both sessions.
pub(super) fn locking_app() -> Application {
    configure()
        .with_config(|config, _| roles::Permission::new("reports.view").register(config))
        .seed_once(seed_management_assignment)
        .create()
}

/// Loads the account committed by the locking host's seeder.
///
/// # Errors
///
/// Returns a storage error or an error if the seeded account is missing.
pub(super) async fn seeded_account() -> laravel::Result<TestAccount> {
    Ok(TestAccount {
        id: db::table("users")
            .value("id")
            .await?
            .ok_or_else(|| laravel::Error::msg("missing seeded account"))?,
    })
}

/// Checks the seeded grant from an independent transaction.
///
/// # Errors
///
/// Returns a storage error if either table cannot be queried.
///
/// # Panics
///
/// Panics if a supporting row is missing or can be locked by the second transaction.
pub(super) async fn assert_management_grant_locked() -> laravel::Result<()> {
    // The request's writes remain inside the test transaction until rollback.
    for table in ["user_roles", "role_permissions"] {
        let grants = db::default_connection()?.outside_transaction().table(table);

        assert_eq!(
            grants.clone().pluck::<String>("role").await?,
            ["curators"],
            "the seeded grant must be visible in {table}"
        );

        let unlocked = grants.lock_for_update().skip_locked().pluck::<String>("role").await?;

        assert!(unlocked.is_empty(), "the write must hold the grant in {table}");
    }

    Ok(())
}

/// Gives an account an initial role assignment.
pub(super) async fn assign_role(account: &TestAccount, role: &str) -> laravel::Result<()> {
    db::table("user_roles")
        .insert(db::values! { user_id: account.id, role: role })
        .await?;

    Ok(())
}
