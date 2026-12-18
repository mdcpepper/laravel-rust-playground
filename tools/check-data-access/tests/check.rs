//! Exercise the module registration step of `just check-data-access` on isolated source trees.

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

/// A new handler and its children escape compiler checks until a crate root reaches them.
#[test]
fn rejects_a_directory_export_in_a_new_file() -> io::Result<()> {
    let handler = "app/src/http/handlers/export.rs";
    let diagnostics = check(
        &[
            ("app/src/lib.rs", "mod http { mod handlers {} }"),
            (handler, "mod storage;"),
            ("app/src/http/handlers/export/storage.rs", "fn export() { read(); }"),
            (
                "app/src/http/handlers/export/src/lib.rs",
                "fn export() { User::query(); }",
            ),
        ],
        false,
    )?;
    assert!(diagnostics.contains(&format!("crates/{handler}:1:1")), "{diagnostics}");
    assert!(diagnostics.contains("export/storage.rs:1:1"), "{diagnostics}");
    assert!(diagnostics.contains("export/src/lib.rs:1:1"), "{diagnostics}");
    assert!(diagnostics.contains("unregistered"), "{diagnostics}");
    assert!(diagnostics.contains("mod"), "{diagnostics}");
    Ok(())
}

/// Test files must be reachable too. A file included by production code and tests still
/// reaches Dylint through the production build.
#[test]
fn follows_conventional_modules_test_fixtures_and_path_overrides() -> io::Result<()> {
    check(
        &[
            (
                "users/src/lib.rs",
                "#[cfg(test)] mod testing; mod http { mod handlers; }",
            ),
            ("users/src/testing.rs", "mod nested;"),
            ("users/src/testing/nested.rs", "fn seed() { db::table(\"users\"); }"),
            (
                "users/src/http/handlers/mod.rs",
                r#"#[path = "../../testing/nested.rs"] mod shared;"#,
            ),
            ("roles/src/lib.rs", "mod r#type;"),
            ("roles/src/type.rs", ""),
            ("app/src/main.rs", "mod console;"),
            ("app/src/console.rs", ""),
            ("app/src/bin/sync/main.rs", "mod jobs;"),
            ("app/src/bin/sync/jobs.rs", ""),
            ("app/src/bin/export.rs", ""),
        ],
        true,
    )?;
    Ok(())
}

/// A file named explicitly with `#[path]` resolves its submodules beside that file.
#[test]
fn follows_children_of_a_module_with_an_explicit_path() -> io::Result<()> {
    check(
        &[
            ("app/src/lib.rs", r#"#[path = "nested/routes.rs"] mod entry;"#),
            ("app/src/nested/routes.rs", "mod export;"),
            ("app/src/nested/export.rs", ""),
        ],
        true,
    )?;
    Ok(())
}

/// An explicit test import can share a source file with a conventional production
/// module. Each import resolves its own child, regardless of declaration order.
#[test]
fn follows_both_module_bases_when_a_source_is_shared() -> io::Result<()> {
    check(
        &[
            (
                "app/src/lib.rs",
                r#"mod shared; #[cfg(test)] #[path = "shared.rs"] mod setup;"#,
            ),
            ("app/src/shared.rs", "mod child;"),
            ("app/src/shared/child.rs", ""),
            ("app/src/child.rs", ""),
        ],
        true,
    )?;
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
