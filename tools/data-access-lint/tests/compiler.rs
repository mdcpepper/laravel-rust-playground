//! Compile isolated production targets with the real database dependencies.
//!
//! Cargo builds a temporary workspace inside `target` using the root lockfile as the
//! starting point for dependency resolution. The fixtures use existing checked queries
//! and SQLx metadata. No database or edits to the application are required.

use std::{
    fs, io,
    path::Path,
    process::{Command, Output},
};

/// Test the same Dylint invocation as CI, including its diagnostics and exit status.
///
/// # Errors
///
/// Propagates errors creating the temporary workspace or launching Cargo.
///
/// # Panics
///
/// Panics if approved code fails or a violation produces unexpected diagnostics.
#[test]
fn protected_data_access() -> io::Result<()> {
    let lint = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = lint.join("../..").canonicalize()?;
    let target = root.join("target");

    fs::create_dir_all(&target)?;

    let fixture = tempfile::tempdir_in(&target)?;

    fs::copy(root.join("Cargo.lock"), fixture.path().join("Cargo.lock"))?;

    copy_fixtures(&lint.join("tests/fixtures"), fixture.path())?;

    let compile = |args: &[&str]| {
        Command::new("cargo")
            .current_dir(fixture.path())
            .env("CARGO_TARGET_DIR", &target)
            .env("SQLX_OFFLINE", "true")
            .env("SQLX_OFFLINE_DIR", root.join(".sqlx"))
            .args(["dylint", "--path"])
            .arg(lint)
            .args(["--no-deps", "--fail-on-no-libraries", "--", "--color", "never"])
            .args(args)
            .output()
    };

    let clean = compile(&["--workspace", "--lib", "--bins"])?;

    assert!(clean.status.success(), "{}", String::from_utf8_lossy(&clean.stderr));

    assert_violations(
        compile(&["-p", "reports", "--lib", "--features", "violations"])?,
        &[
            "laravel::db::table",
            "unchecked Builder::count",
            "report_query returning Builder",
        ],
        &[
            "reports/src/repository/export.rs:",
            "reports/src/repository/mod.rs:",
            "return domain data",
        ],
    );

    assert_violations(
        compile(&["-p", "test-reports", "--lib", "--features", "violations"])?,
        &["laravel::db::table", "reports returning Builder"],
        &[
            "test-support/src/lib.rs:",
            "test-support/src/repository/mod.rs:",
            "return domain data",
        ],
    );

    assert_violations(
        compile(&["-p", "users", "--lib", "--features", "violations"])?,
        &[
            "inline Transaction::query",
            "unchecked Transaction::query",
            "unchecked Transaction::schema",
            "unchecked sqlx::raw_sql",
            "unchecked sqlx::query_file!",
            "unchecked RawSql::fetch_all",
            "unchecked ConnectionConfig::initialize",
            "unchecked Transaction::query",
            "unchecked Transaction::query",
            "unchecked Transaction::query",
            "unchecked Transaction::query",
            "unchecked laravel::db::table",
            "unchecked User::query",
            "unchecked sqlx::query_as",
            "unchecked QueryBuilder::new",
            "unchecked QueryBuilder::push",
            "unchecked ConnectionConfig::initialize",
            "unchecked sqlx::query!",
            "inline kernel::query_file!",
            "unchecked sqlx::query_file!",
            "unchecked Executor::execute",
            "unchecked sqlx::raw_sql",
            "unchecked sqlx::raw_sql",
            "unchecked sqlx::query_scalar",
            "User::query",
            "User::delete",
            "User::update_values",
            "User::find_or_fail",
            "DirectoryRecord::all",
            "Report::all",
            "laravel::db::table",
            "Transaction::query",
            "Connection::table",
            "sqlx::query_as",
            "sqlx::raw_sql",
            "QueryBuilder::new",
            "Executor::execute",
            "Executor::fetch_many",
            "Statement::query",
            "sqlx::raw_sql",
            "RawSql::execute",
            "sqlx::raw_sql",
            "RawSql::execute",
            "User::query",
            "Builder::increment",
            "Builder::decrement",
            "Builder::paginate",
            "RawSql::fetch_all",
            "Query::execute",
            "Map::fetch_one",
            "QueryAs::fetch",
            "QueryScalar::fetch_optional",
            "report returning RawSql",
            "count_query returning QueryScalar",
            "sqlx::query",
            "laravel::db::raw!",
            "laravel::db::query!",
            "laravel::model::update!",
            "sqlx::query_file!",
            "Transaction::query",
            "kernel::query_file!",
            "laravel::db::table",
            "laravel::db::query!",
            "Transaction::query",
        ],
        &[
            "handler.rs:",
            "database/migrations/register_permission.rs:",
            "database/seeders/mod.rs:",
            "pass include_str!",
            "so SQLx checks the query",
            "src/repository/mod.rs:",
            "acceptance.rs:",
            "export.rs:",
            "src/database/migrations/mod.rs:",
            "src/database/seeders/mod.rs:",
            "return domain data",
        ],
    );

    assert_violations(
        compile(&["-p", "roles", "--lib", "--features", "violations"])?,
        &[
            "laravel::db::table",
            "unchecked laravel::db::table",
            "unchecked laravel::db::query!",
            "unchecked Transaction::query",
            "inline Transaction::query",
            "assignments returning Builder",
            "role_count returning Query",
            "Builder::delete",
            "Builder::count",
            "Query::scalar",
            "Query::cursor",
        ],
        &[
            "lib.rs:",
            "database/tenant_migrations/install.rs:",
            "src/repository/postgres/backup.rs:",
            "src/repository/postgres/mod.rs:",
            "return domain data",
        ],
    );

    assert_violations(
        compile(&["-p", "users", "--bin", "users", "--features", "bin-bypass"])?,
        &["laravel::db::table"],
        &["main.rs:"],
    );

    Ok(())
}

/// Preserve package-relative source paths when compiling the fixture workspace.
///
/// # Errors
///
/// Propagates failures reading the fixtures or creating files in the temporary workspace.
fn copy_fixtures(source: &Path, destination: &Path) -> io::Result<()> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let mut path = destination.join(entry.file_name());

        if entry.file_type()?.is_dir() {
            fs::create_dir(&path)?;
            copy_fixtures(&entry.path(), &path)?;
        } else {
            if path.ends_with("Cargo.toml.in") {
                path.set_file_name("Cargo.toml");
            }

            fs::copy(entry.path(), path)?;
        }
    }

    Ok(())
}

/// Each prohibited operation should produce one diagnostic at its source with a remedy.
///
/// # Panics
///
/// Panics on an unexpected exit status, operation, source location or missing remedy.
fn assert_violations(output: Output, expected: &[&str], details: &[&str]) {
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(!output.status.success(), "direct access allowed\n{stderr}");

    let mut actual: Vec<_> = stderr
        .lines()
        .filter_map(|line| {
            line.strip_prefix("error: direct data access via ")
                .map(str::to_owned)
                .or_else(|| {
                    line.strip_prefix("error: ")?
                        .strip_suffix(" requires a .sql file")
                        .map(|name| format!("inline {name}"))
                })
                .or_else(|| {
                    line.strip_prefix("error: ")?
                        .strip_suffix(" bypasses kernel::query_file!")
                        .map(|name| format!("unchecked {name}"))
                })
        })
        .collect();

    let mut expected = expected.to_vec();

    actual.sort_unstable();
    expected.sort_unstable();

    assert_eq!(actual, expected, "{stderr}");

    for detail in details {
        assert!(stderr.contains(detail), "missing {detail} in {stderr}");
    }

    assert!(
        stderr.contains("ListUsersAction") && stderr.contains("GrantRoleAction"),
        "{stderr}"
    );
}
