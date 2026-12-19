//! Exercise the workspace checks in `just check-data-access` on isolated source trees.

use std::{fs, io, path::Path, process::Command};

/// Cargo resolves workspace inheritance and aliases even for inactive dependencies.
#[test]
fn fixture_libraries_are_dev_dependencies_only() -> io::Result<()> {
    let workspace = tempfile::tempdir()?;
    let root = workspace.path();
    fs::write(
        root.join("Cargo.toml"),
        r#"
            [workspace]
            members = ["crates/app", "crates/users/test-support", "tests/postgres"]
            resolver = "3"

            [workspace.dependencies]
            accounts = { package = "test-accounts", path = "crates/users/test-support" }
            test-postgres = { path = "tests/postgres" }
        "#,
    )?;

    for (path, name) in [
        ("crates/users/test-support", "test-accounts"),
        ("tests/postgres", "test-postgres"),
        ("crates/app", "app"),
    ] {
        let package = root.join(path);
        fs::create_dir_all(package.join("src"))?;
        fs::write(package.join("src/lib.rs"), "")?;
        fs::write(
            package.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\n"),
        )?;
    }

    let manifest = root.join("crates/app/Cargo.toml");
    let app = fs::read_to_string(&manifest)?;
    fs::write(
        &manifest,
        format!("{app}[dev-dependencies]\naccounts.workspace = true\ntest-postgres.workspace = true"),
    )?;
    run(root, true)?;

    for (section, name, dependency) in [
        ("dependencies", "accounts", "accounts.workspace = true"),
        ("build-dependencies", "test-postgres", "test-postgres.workspace = true"),
        (
            "target.'cfg(any())'.dependencies",
            "fixtures",
            "fixtures = { package = 'test-accounts', path = '../users/test-support', optional = true }",
        ),
    ] {
        fs::write(&manifest, format!("{app}[{section}]\n{dependency}"))?;
        let diagnostics = run(root, false)?;
        assert!(diagnostics.contains("crates/app/Cargo.toml"), "{diagnostics}");
        assert!(diagnostics.contains(&format!("`{name}`")), "{diagnostics}");
        assert!(diagnostics.contains("[dev-dependencies]"), "{diagnostics}");
    }

    Ok(())
}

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

    for (path, source) in files {
        let file = crates.join(path);

        fs::create_dir_all(file.parent().unwrap_or(&crates))?;
        fs::write(file, source)?;
    }

    fs::write(
        workspace.path().join("Cargo.toml"),
        "[workspace]\nmembers = ['crates/*']\nresolver = '3'",
    )?;

    for entry in fs::read_dir(&crates)? {
        let package = entry?;
        let manifest = package.path().join("Cargo.toml");

        if !manifest.exists() {
            let name = package.file_name();

            fs::write(
                manifest,
                format!(
                    "[package]\nname = '{}'\nversion = '0.1.0'\nedition = '2024'",
                    name.to_string_lossy()
                ),
            )?;
        }
    }

    run(workspace.path(), success)
}

/// Cargo determines membership and entry points, even when the package has a custom root.
#[test]
fn discovers_new_packages_and_uses_their_declared_targets() -> io::Result<()> {
    let diagnostics = check(
        &[
            (
                "reports/Cargo.toml",
                "[package]\nname='reports'\nversion='0.1.0'\nautobins=false\n[lib]\npath='src/report.rs'",
            ),
            ("reports/src/report.rs", "mod details;"),
            ("reports/src/details.rs", ""),
            ("reports/src/bin/export.rs", ""),
        ],
        false,
    )?;

    assert!(diagnostics.contains("reports/src/bin/export.rs:1:1"), "{diagnostics}");
    assert!(!diagnostics.contains("report.rs:"), "{diagnostics}");
    assert!(!diagnostics.contains("details.rs:"), "{diagnostics}");

    Ok(())
}

/// A root outside src can register a shared file, but an integration test cannot.
#[test]
fn follows_external_library_roots_without_counting_test_imports() -> io::Result<()> {
    let diagnostics = check(
        &[
            (
                "reports/Cargo.toml",
                "[package]\nname='reports'\nversion='0.1.0'\n[lib]\npath='lib.rs'",
            ),
            (
                "reports/lib.rs",
                r#"
                    #[cfg(test)] #[path = "./src/shared.rs"] mod fixture;
                    #[cfg(not(test))] #[path = "./src/shared.rs"] mod shared;
                "#,
            ),
            ("reports/src/shared.rs", "mod detail;"),
            ("reports/src/detail.rs", ""),
            ("reports/src/orphan.rs", ""),
            ("reports/tests/export.rs", r#"#[path = "../src/orphan.rs"] mod orphan;"#),
        ],
        false,
    )?;

    assert!(diagnostics.contains("reports/src/orphan.rs:1:1"), "{diagnostics}");
    assert!(!diagnostics.contains("shared.rs:"), "{diagnostics}");
    assert!(!diagnostics.contains("detail.rs:"), "{diagnostics}");

    Ok(())
}

/// An unsupported override must not implicitly register another source in the package.
#[test]
fn rejects_unreachable_files_with_invalid_path_overrides() -> io::Result<()> {
    let diagnostics = check(
        &[
            (
                "app/src/lib.rs",
                r#"
                    #[path("hidden.rs")] mod malformed;
                    #[path = "../../../../crates/app/src/hidden.rs"] mod outside;
                "#,
            ),
            ("app/src/hidden.rs", ""),
        ],
        false,
    )?;

    assert!(diagnostics.contains("app/src/hidden.rs:1:1"), "{diagnostics}");

    Ok(())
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

    assert!(missing.contains("Cargo.toml"), "{missing}");

    fs::create_dir_all(empty.path().join("crates/app/src"))?;
    fs::write(empty.path().join("Cargo.toml"), "[workspace]\nmembers=['crates/app']")?;

    fs::write(
        empty.path().join("crates/app/Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'",
    )?;

    fs::write(empty.path().join("crates/app/src/lib.rs"), "")?;
    fs::write(empty.path().join("crates/app/src/broken.rs"), [0xff])?;

    let unreadable = run(empty.path(), false)?;

    assert!(unreadable.contains("broken.rs"), "{unreadable}");

    let invalid = check(&[("roles/src/lib.rs", ""), ("roles/src/bad.rs", "fn broken(")], false)?;

    assert!(invalid.contains("bad.rs:1"), "{invalid}");

    Ok(())
}
