//! Keep production code visible to the protected data access lint.
//!
//! Run `just check-data-access` from the workspace root. CI runs the same two checks
//! without a database or a working-copy diff.
//!
//! Cargo includes each package directly under `crates/` in the workspace. Both
//! checks follow workspace membership, including nested members and tools. A new
//! package needs no lint configuration. Run `cargo check` to update `Cargo.lock`
//! before running the locked checks.
//!
//! 1. This binary rejects normal and build dependencies on test fixtures and
//!    unregistered Rust files in each workspace member's `src`
//!    tree. Register a new file with a `mod` declaration reachable from a library or
//!    binary root. Even a test fixture needs a declaration, usually under `#[cfg(test)]`.
//! 2. Dylint checks production libraries and binaries after macro expansion. It uses
//!    Rust's resolved definitions and types, including aliases and re-exports.
//!    A handler may open a transaction and pass it with the permit to the
//!    [directory action](../users/struct.ListUsersAction.html) or the
//!    [role grant action](../roles/struct.GrantRoleAction.html).
//!
//! ## Where queries belong
//!
//! Put Laravel and `SQLx` access in a library's top-level `crate::repository` module.
//! Declare `mod repository;` in `src/lib.rs` and put the implementation in
//! `src/repository/mod.rs` and its child modules. Dylint checks both the module
//! path and the resolved file location under `src/repository/`. A binary, a
//! sibling module, or a file imported from outside that directory with `#[path]`
//! does not qualify. No attribute or crate list is needed.
//!
//! In `roles`, only `roles::repository::postgres` and its descendants under
//! `src/repository/postgres/` may issue repository queries. The parent defines
//! the storage contract and stays subject to the lint.
//!
//! The invitation writer also uses `kernel::query_file!` in `InvitationAcceptance::prepare`
//! and `activate` to lock and activate the pending account in the same transaction as
//! its role grants. Package migrations and seeders may issue setup queries.
//!
//! ## SQL files
//!
//! Keep SQL in the owning crate's `database/queries/` directory. Repositories and
//! seeders must use `kernel::query_file!` with a literal `.sql` path. The macro lets
//! `SQLx` check the statement at compile time and Laravel run it on the caller's
//! transaction. Direct `sqlx::query_file!` calls and `tx.query(include_str!(…))`
//! bypass that contract and fail the lint.
//!
//! Migrations can use schema builders and file-backed SQL because the target schema
//! may not exist yet. Pass `include_str!("../queries/create_invitations.sql")`
//! directly to `tx.query` for migration SQL.
//!
//! Rust excludes `#[cfg(test)]` items from this check. Keep fixtures used by a single
//! package in its own tests. When multiple packages need the same domain fixtures,
//! share them through a dev dependency at `crates/<domain>/test-support`. These
//! libraries and `tests/postgres` can use inline queries in their repositories.
//! Every workspace member must use `[dev-dependencies]` for these packages. The
//! check reads Cargo's declared dependency paths, including renamed, inherited,
//! optional and target-specific dependencies, even when they are inactive.
//! The checks on module location and exposed executable queries still apply.
//!
//! ## Indirect access
//!
//! Outside trusted storage, the lint flags references to known database functions
//! even when another function will call them later. For example, it flags the use
//! of `sqlx::raw_sql` in a function pointer assignment or as an `Option::map` callback.
//!
//! Keep executable Laravel and `SQLx` queries inside the repository. The lint checks
//! the return types of functions and methods declared visible outside the repository.
//! For example, a public function returning `sqlx::RawSql` or `laravel::db::Builder`
//! would let a handler decide how to use the query. The lint also flags execution
//! methods such as `RawSql::fetch_all` and `Builder::delete` in the handler, even
//! if the query came from a dependency.
//!
//! Return a domain result such as a [page of users](../users/type.UsersPage.html).
//! The page streams approved rows using the caller's transaction without exposing
//! the underlying query.
//!
//! ## Running the checks
//!
//! Run `just setup-data-access` once to install `cargo-dylint`, `dylint-link` and the
//! nightly compiler pinned in `tools/data-access-lint`. The application stays on stable Rust.
//!
//! Run `cargo test --locked -p check-data-access` to exercise dependency and module checks.
//! Run `cargo test --locked` in `tools/data-access-lint` to test the compiler diagnostics.
//! Review the authorization checks for every new repository. For exceptions outside
//! the convention, document the proof in the lint and add a fixture showing that
//! adjacent code still fails.
//!
//! ## Limits
//!
//! The file check uses library and binary roots from `cargo metadata`, including custom
//! paths. It follows inline and file modules and literal
//! `#[path]` attributes. It reads declarations in all configurations. Use ordinary
//! modules for source files under `src` since generated declarations and `include!`
//! are invisible to this step. Only code compiled in the selected configuration reaches
//! the lint. A function pointer supplied by a dependency may arrive without a
//! visible reference to the original function. Review callbacks with unknown
//! targets, custom wrappers that hide queries and other database clients. Reviewers also
//! need to verify the authorization decision and database privileges.

mod test_support;

use std::{
    collections::{BTreeMap, HashSet},
    error::Error,
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode},
};

use syn::{Expr, Item, ext::IdentExt};

/// Report misplaced fixture dependencies and files that no library or binary can reach.
///
/// # Errors
///
/// Returns a path and the underlying failure for missing, unreadable or invalid inputs.
/// Also propagates errors writing diagnostics.
fn main() -> Result<ExitCode, Box<dyn Error>> {
    let mut sources = BTreeMap::new();
    let mut pending = Vec::new();
    let mut invalid_dependencies = false;

    let workspace = workspace()?;

    for package in workspace.packages {
        let manifest = package.manifest_path.strip_prefix(&workspace.workspace_root)?;

        for dependency in package.dependencies {
            if let Some(message) = dependency.fixture_violation(&workspace.workspace_root) {
                writeln!(io::stderr(), "{}: {message}", manifest.display())?;
                invalid_dependencies = true;
            }
        }

        let root = manifest.with_file_name("src");

        if root.try_exists()? {
            collect_sources(&root, &mut sources)?;
        }

        for target in package.targets {
            if target
                .kind
                .iter()
                .any(|kind| matches!(kind.as_str(), "test" | "example" | "bench" | "custom-build"))
            {
                continue;
            }

            let file = target.src_path.strip_prefix(&workspace.workspace_root)?.to_owned();

            if !sources.contains_key(&file) {
                sources.insert(file.clone(), read_source(&file)?);
            }

            pending.push(Module::root(file));
        }
    }

    // A #[path] import and a conventional import of the same source resolve children differently.
    let mut visited = HashSet::new();

    while let Some(module) = pending.pop() {
        if visited.contains(&module) {
            continue;
        }

        if let Some(syntax) = sources.get(&module.file) {
            let directory = module.file.parent().unwrap_or(Path::new(""));

            module_files(&syntax.items, &module.base, directory, &mut pending);

            visited.insert(module);
        }
    }

    for module in visited {
        sources.remove(&module.file);
    }

    for file in sources.keys() {
        writeln!(
            io::stderr(),
            "{}:1:1: unregistered Rust source. Add a `mod` declaration so the compiler can check this file.",
            file.display()
        )?;
    }

    Ok(if sources.is_empty() && !invalid_dependencies {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Workspace paths and members reported by Cargo without external dependencies.
#[derive(serde::Deserialize)]
struct Workspace {
    /// Absolute base for diagnostics and module traversal.
    workspace_root: PathBuf,

    /// All members, including those outside the default build.
    packages: Vec<Package>,
}

/// Paths needed to check a single workspace member.
#[derive(serde::Deserialize)]
struct Package {
    /// Manifest next to the member's source tree.
    manifest_path: PathBuf,

    /// Declared dependencies across all targets and features.
    dependencies: Vec<Dependency>,

    /// Includes both inferred and explicitly declared targets.
    targets: Vec<Target>,
}

/// Cargo resolves workspace inheritance before reporting these fields.
#[derive(serde::Deserialize)]
struct Dependency {
    /// Package name before renaming.
    name: String,

    /// Local dependency key if the manifest supplies an alias.
    rename: Option<String>,

    /// Cargo reports null for normal dependencies, `build` or `dev` otherwise.
    kind: Option<String>,

    /// Absolute directory for a path dependency.
    path: Option<PathBuf>,
}

impl Dependency {
    /// Check the package directory even when a consumer renames the dependency.
    fn fixture_violation(&self, root: &Path) -> Option<String> {
        let section = match self.kind.as_deref() {
            Some("dev") => return None,
            Some("build") => "build-dependencies",
            _ => "dependencies",
        };

        let path = self.path.as_deref()?.strip_prefix(root).ok()?;
        if !test_support::is_fixture_package(path) {
            return None;
        }

        let name = self.rename.as_ref().unwrap_or(&self.name);
        Some(format!(
            "`{name}` in [{section}] uses test fixtures from {}. Move it to [dev-dependencies].",
            path.display()
        ))
    }
}

/// Cargo's description of a compilation root.
#[derive(serde::Deserialize)]
struct Target {
    /// Identifies libraries and binaries separately from tests and build scripts.
    kind: Vec<String>,

    /// Entry point after applying manifest overrides.
    src_path: PathBuf,
}

/// Discover the packages selected by `cargo check --workspace`.
///
/// # Errors
///
/// Propagates process errors, invalid manifests and malformed metadata.
fn workspace() -> Result<Workspace, Box<dyn Error>> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version=1", "--no-deps", "--offline"])
        .output()?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }

    Ok(serde_json::from_slice(&output.stdout)?)
}

/// A source file and the directory Rust searches for its child modules.
#[derive(Eq, Hash, PartialEq)]
struct Module {
    /// Workspace-relative source path.
    file: PathBuf,

    /// Directory used for child declarations without an explicit path.
    base: PathBuf,
}

impl Module {
    /// Crate roots and explicit `#[path]` modules look for children beside the source file.
    fn root(file: PathBuf) -> Self {
        let base = file.parent().unwrap_or(Path::new("")).to_owned();

        Self { file, base }
    }
}

/// Queue conventional module filenames and literal `#[path]` overrides, including inline children.
fn module_files(items: &[Item], base: &Path, directory: &Path, pending: &mut Vec<Module>) {
    for item in items {
        let Item::Mod(module) = item else { continue };
        let explicit = module.attrs.iter().find_map(|attr| module_path(directory, attr));
        let child = base.join(module.ident.unraw().to_string());

        if let Some((_, nested)) = &module.content {
            let folder = explicit.as_ref().unwrap_or(&child);

            module_files(nested, folder, folder, pending);
        } else if let Some(path) = explicit {
            pending.push(Module::root(path));
        } else {
            pending.push(Module {
                file: child.with_extension("rs"),
                base: child.clone(),
            });

            pending.push(Module {
                file: child.join("mod.rs"),
                base: child,
            });
        }
    }
}

/// Match relative paths such as `../tests/shared.rs` to the same file found during traversal.
fn module_path(directory: &Path, attr: &syn::Attribute) -> Option<PathBuf> {
    if !attr.path().is_ident("path") {
        return None;
    }

    let syn::Meta::NameValue(pair) = &attr.meta else {
        return None;
    };

    let Expr::Lit(value) = &pair.value else { return None };
    let syn::Lit::Str(path) = &value.lit else { return None };

    let mut file = directory.to_owned();

    for component in Path::new(&path.value()).components() {
        match component {
            Component::Normal(name) => file.push(name),
            Component::CurDir => {}
            Component::ParentDir if file.pop() => {}
            _ => return None,
        }
    }

    Some(file)
}

/// Surface filesystem errors rather than silently skipping an unreadable tree.
///
/// # Errors
///
/// Fails if a directory cannot be read or a Rust file cannot be read or parsed.
fn collect_sources(root: &Path, sources: &mut BTreeMap<PathBuf, syn::File>) -> Result<(), Box<dyn Error>> {
    let entries = fs::read_dir(root).map_err(|error| format!("{}: {error}", root.display()))?;

    for entry in entries {
        let entry = entry?;
        let path = entry.path();

        if entry.file_type()?.is_dir() {
            collect_sources(&path, sources)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let syntax = read_source(&path)?;
            sources.insert(path, syntax);
        }
    }

    Ok(())
}

/// Parse a module, including crate roots outside the conventional source directory.
///
/// # Errors
///
/// Reports the path and, for invalid syntax, the line to fix.
fn read_source(path: &Path) -> Result<syn::File, Box<dyn Error>> {
    let source = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;

    Ok(syn::parse_file(&source)
        .map_err(|error| format!("{}:{}: {error}", path.display(), error.span().start().line))?)
}
