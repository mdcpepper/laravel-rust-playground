//! Exercise the local and CI command on isolated source trees.

use std::{fs, io, path::Path, process::Command};

/// Run the checker from a temporary workspace, returning its diagnostics.
///
/// # Errors
///
/// Returns an error if setup or running the checker fails.
///
/// # Panics
///
/// Panics if the process status differs from the expected outcome.
fn check(files: &[(&str, &str)], success: bool) -> io::Result<String> {
    let workspace = tempfile::tempdir()?;
    let crates = workspace.path().join("crates");
    for name in ["app", "roles", "users"] {
        fs::create_dir_all(crates.join(name).join("src"))?;
    }
    for (path, source) in files {
        let file = crates.join(path);
        fs::create_dir_all(file.parent().unwrap_or(&crates))?;
        fs::write(file, source)?;
    }
    run(workspace.path(), success)
}

/// Assert the process exit status and preserve diagnostics for more specific assertions.
///
/// # Errors
///
/// Returns an error if the process cannot start or its output cannot be collected.
///
/// # Panics
///
/// Panics if the process status differs from the expected outcome.
fn run(workspace: &Path, success: bool) -> io::Result<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_check-data-access"))
        .current_dir(workspace)
        .output()?;
    let diagnostics = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.success(), success, "{diagnostics}");
    Ok(diagnostics)
}

/// A new handler should go through the approved page, even before its module is registered.
#[test]
fn rejects_a_directory_export_in_a_new_file() -> io::Result<()> {
    let handler = "app/src/http/handlers/export.rs";
    let diagnostics = check(&[(handler, "fn export() { User::query(); }")], false)?;
    assert!(diagnostics.contains(&format!("crates/{handler}:1:15")), "{diagnostics}");
    assert!(diagnostics.contains("User::query"), "{diagnostics}");
    assert!(diagnostics.contains("ListUsersAction"), "{diagnostics}");
    Ok(())
}

/// Check direct imports, renames, grouped paths, fully qualified calls and macro invocations.
#[test]
fn rejects_storage_entry_points_in_actions_and_jobs() -> io::Result<()> {
    let action = r#"
        use laravel::{db::{self as store, table as rows}, model::update};
        fn grant() {
            rows("user_roles").insert(values);
            store :: query ! ("DELETE FROM user_roles");
            update!(user { name: "Admin" });
        }
    "#;
    let job = r#"
        use kernel::query_file as checked;
        use sqlx::{self as sql, query_as as read};
        fn export() {
            use users::User as Account;
            Account::find_or_fail(id);
            checked!(tx, "directory.sql");
            sql::query("SELECT * FROM users");
            read::<_, Row>(statement);
            ::sqlx::query_scalar!(statement);
            laravel::db::raw("users");
        }
    "#;
    let diagnostics = check(
        &[
            ("roles/src/actions/grant.rs", action),
            ("users/src/jobs/export.rs", job),
        ],
        false,
    )?;
    for operation in [
        "laravel::db::table",
        "laravel::db::query!",
        "laravel::model::update!",
        "users::User::find_or_fail",
        "kernel::query_file!",
        "sqlx::query(",
        "sqlx::query_as",
        "sqlx::query_scalar!",
        "laravel::db::raw",
        "GrantRoleAction",
    ] {
        assert!(diagnostics.contains(operation), "Missing {operation} in {diagnostics}");
    }
    Ok(())
}

/// Renaming a module and then a call must not hide the operation or affect a sibling's imports.
#[test]
fn resolves_local_aliases_in_their_own_scope() -> io::Result<()> {
    let source = r#"
        mod export {
            use driver::query as run;
            use sqlx as driver;
            fn execute() { run("SELECT * FROM users"); }
        }
        mod worker {
            use jobs::execute as run;
            fn execute() { run(job); }
        }
    "#;
    let diagnostics = check(&[("app/src/commands.rs", source)], false)?;
    assert_eq!(diagnostics.lines().count(), 1, "{diagnostics}");
    assert!(diagnostics.contains("sqlx::query()"), "{diagnostics}");
    Ok(())
}

/// A child module imports its parent's aliases explicitly. Blocks inherit their module's imports.
#[test]
fn follows_explicit_parent_imports_without_leaking_names() -> io::Result<()> {
    let source = r#"
        use laravel::db as store;
        use kernel::query_file as checked;
        use sqlx::query as submit;
        mod export {
            use super::{store, checked as run};
            fn read() {
                { store::table("users"); }
                self::run!(tx, "page.sql");
            }
        }
        mod other {
            fn submit(_: Job) {}
            fn handle() { submit(task); }
        }
    "#;
    let diagnostics = check(&[("app/src/jobs.rs", source)], false)?;
    assert_eq!(diagnostics.lines().count(), 2, "{diagnostics}");
    assert!(diagnostics.contains("laravel::db::table"), "{diagnostics}");
    assert!(diagnostics.contains("kernel::query_file!"), "{diagnostics}");
    Ok(())
}

/// A query builder starts a query even when the receiver of the eventual fetch is anonymous.
#[test]
fn catches_builders_and_batch_executors() -> io::Result<()> {
    let source = r#"
        use sqlx::{QueryBuilder as Builder, Executor};
        fn run() {
            Builder::<Postgres>::new("SELECT * FROM users").build().fetch_all(&pool);
            Executor::execute_many(pool, statements);
            conn.fetch_many(statements);
            sqlx::query_builder::QueryBuilder::<Postgres>::new("SELECT * FROM users");
            sqlx::prelude::Executor::fetch_one(pool, sql);
        }
    "#;
    let diagnostics = check(&[("app/src/commands.rs", source)], false)?;
    assert_eq!(diagnostics.lines().count(), 5, "{diagnostics}");
    assert!(diagnostics.contains("sqlx::QueryBuilder::new"), "{diagnostics}");
    assert!(diagnostics.contains("execute_many"), "{diagnostics}");
    assert!(diagnostics.contains("fetch_many"), "{diagnostics}");
    Ok(())
}

/// SQL on a transaction, a connection or a named account is direct access.
#[test]
fn flags_database_methods_but_allows_action_calls_and_uri_queries() -> io::Result<()> {
    let source = r#"
        async fn run(tx: &mut Transaction<'_>, reader: Authorized<User, ListUsers>, list: Inject<ListUsersAction>) {
            db::transaction(async |tx| list.execute(reader.permit(), tx).await).await?;
            uri.query();
            let mut writer = db::begin().await?;
            writer.query(statement);
            db::default_connection()?.table("roles");
            tx.execute(sql);
            connection.execute("DELETE FROM users");
            user.delete().await?;
        }
    "#;
    let diagnostics = check(&[("roles/src/command.rs", source)], false)?;
    assert_eq!(diagnostics.lines().count(), 5, "{diagnostics}");
    for operation in [".query(", ".table(", ".execute(", ".delete("] {
        assert!(diagnostics.contains(operation), "{diagnostics}");
    }
    Ok(())
}

/// Test items cannot hide a production call on either side of them.
#[test]
fn checks_production_items_around_test_code() -> io::Result<()> {
    let source = r#"
        fn before() { db::table("users"); }
        #[cfg(test)]
        mod fixtures { mod nested { fn seed() { db::query!("fixture"); } } }
        #[cfg(test)]
        fn helper() { User::factory(); }
        #[test]
        fn example() { sqlx::query("test"); }
        impl Worker {
            #[cfg(test)]
            fn setup() { db::table("users"); }
            fn after() { db :: table ("user_roles"); }
        }
    "#;
    let diagnostics = check(&[("users/src/actions/mixed.rs", source)], false)?;
    assert_eq!(diagnostics.lines().count(), 2, "{diagnostics}");
    assert!(diagnostics.contains("mixed.rs:2:"), "{diagnostics}");
    assert!(diagnostics.contains("mixed.rs:12:"), "{diagnostics}");
    Ok(())
}

/// The two persistence modules and test-only setup may run queries.
#[test]
fn allows_owned_storage_and_test_setup() -> io::Result<()> {
    let handler = r#"
        /// Example: User::all()
        fn handler() {
            // db::table("users");
            let example = "sqlx::query(...)";
            uri.query();
            db::transaction(async |tx| action.execute(actor.permit(), tx).await);
        }
    "#;
    check(
        &[
            (
                "users/src/repository/database.rs",
                r#"fn read() { kernel::query_file!(tx, "page.sql"); }"#,
            ),
            (
                "roles/src/repository/postgres/assignments/grants.rs",
                "fn write() { tx.query(sql); }",
            ),
            ("users/src/lib.rs", "#[cfg(test)] mod testing;"),
            ("users/src/testing.rs", r#"fn seed() { db::table("roles"); }"#),
            ("roles/src/permit/requirement.rs", "#[cfg(test)] mod tests;"),
            (
                "roles/src/permit/requirement/tests.rs",
                r#"fn seed() { sqlx::query("INSERT ..."); }"#,
            ),
            ("app/src/handlers.rs", handler),
        ],
        true,
    )?;
    Ok(())
}

/// A nested test fixture is exempt only if no production module uses the same source.
#[test]
fn distinguishes_test_descendants_from_shared_sources() -> io::Result<()> {
    let diagnostics = check(
        &[
            (
                "users/src/lib.rs",
                r#"
                #[cfg(test)] mod tests;
                #[cfg(test)] #[path = "helper.rs"] mod seed;
                mod jobs;
            "#,
            ),
            ("users/src/tests.rs", "mod nested; mod shared;"),
            ("users/src/jobs/mod.rs", r#"#[path = "../tests/shared.rs"] mod real;"#),
            ("users/src/tests/nested.rs", "fn seed() { tx.query(sql); }"),
            ("users/src/helper.rs", "fn seed() { User::factory(); }"),
            ("users/src/tests/shared.rs", "fn write() { tx.query(sql); }"),
        ],
        false,
    )?;
    assert_eq!(diagnostics.lines().count(), 1, "{diagnostics}");
    assert!(diagnostics.contains("shared.rs:1:"), "{diagnostics}");
    Ok(())
}

/// Cargo builds binary entry points independently of any test-only module declarations.
#[test]
fn test_imports_cannot_exempt_binary_entry_points() -> io::Result<()> {
    let diagnostics = check(
        &[
            (
                "app/src/lib.rs",
                r#"
                #[cfg(test)] #[path = "bin/export.rs"] mod export;
                #[cfg(test)] #[path = "bin/sync/main.rs"] mod sync;
            "#,
            ),
            ("app/src/bin/export.rs", "fn main() { User::query(); }"),
            ("app/src/bin/sync/main.rs", "fn main() { db::table(\"user_roles\"); }"),
        ],
        false,
    )?;
    assert!(diagnostics.contains("bin/export.rs:1:"), "{diagnostics}");
    assert!(diagnostics.contains("bin/sync/main.rs:1:"), "{diagnostics}");
    Ok(())
}

/// Only the transaction-bound writer may use checked queries in the acceptance module.
#[test]
fn keeps_the_invitation_exception_on_the_writer() -> io::Result<()> {
    let source = r#"
        impl<'tx> InvitationAcceptance<'tx> {
            fn prepare() { kernel::query_file!(tx, "database/queries/lock_invited_account.sql"); }
            fn activate() { kernel::query_file!(tx, "database/queries/accept_invitation.sql"); }
            fn other() { tx.query("DELETE FROM users"); }
        }
        fn bypass() { kernel::query_file!(tx, "database/queries/accept_invitation.sql"); }
    "#;
    let diagnostics = check(&[("users/src/invitations/acceptance.rs", source)], false)?;
    assert_eq!(diagnostics.lines().count(), 2, "{diagnostics}");
    assert!(diagnostics.contains("acceptance.rs:5:"), "{diagnostics}");
    assert!(diagnostics.contains("acceptance.rs:7:"), "{diagnostics}");
    Ok(())
}

/// An incomplete scan must fail with a location a developer can fix.
#[test]
fn rejects_missing_unreadable_or_invalid_sources() -> io::Result<()> {
    let empty = tempfile::tempdir()?;
    let missing = run(empty.path(), false)?;
    assert!(missing.contains("crates/app/src"), "{missing}");
    fs::create_dir_all(empty.path().join("crates/app/src"))?;
    fs::write(empty.path().join("crates/app/src/broken.rs"), [0xff])?;
    let unreadable = run(empty.path(), false)?;
    assert!(unreadable.contains("broken.rs"), "{unreadable}");
    let invalid = check(&[("roles/src/bad.rs", "fn broken(")], false)?;
    assert!(invalid.contains("bad.rs:1"), "{invalid}");
    Ok(())
}
