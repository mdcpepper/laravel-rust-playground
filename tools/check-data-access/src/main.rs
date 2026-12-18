//! Check production Rust sources for direct access to protected data.
//!
//! Run `just check-data-access` at the workspace root. The checker scans every Rust file in
//! the `src` trees of app, roles and users, including new files. It needs no database or diff.
//! A violation or an unreadable or malformed input fails the command.
//!
//! Keep Laravel and `SQLx` queries, checked query macros and account model operations in
//! `users/src/repository` or `roles/src/repository/postgres`. The invitation writer also
//! uses `kernel::query_file!` in `InvitationAcceptance::prepare` and `activate` to lock and
//! activate the account in the same transaction as its grants. Tests and `#[cfg(test)]`
//! fixtures may set up data directly. Migrations, seeders and kernel infrastructure sit
//! outside the scanned trees.
//!
//! For a new storage location, document the authorization proof it consumes, narrow the
//! exception to the reviewed module or item, and cover its boundary with a fixture.
//! Run `cargo test --locked -p check-data-access` to exercise those fixtures.
//!
//! ## Limits
//!
//! This source check follows explicit imports within a file, including `self` and
//! `super` paths in inline modules. It tracks literal `#[path]` attributes and ordinary
//! module declarations to recognize files used only by tests. It cannot resolve wildcard
//! imports, cross-file re-exports, generated code, macro bodies or dynamic dispatch.
//!
//! A method named `table` or `query` with arguments is treated as storage even on an unknown
//! receiver. A zero-argument URI query is permitted. Ambiguous executor calls require a
//! receiver named `db`, `tx`, `transaction`, `conn`, `connection` or `pool`, or a string literal
//! as their first argument. Account mutations match a receiver named `user` or `account`.
//! Review other receiver names and wrappers manually.
//! This convention complements typed permits and does not constrain database credentials.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    error::Error,
    fs,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    process::ExitCode,
};

use proc_macro2::Span;
use syn::{
    Expr, Item, Stmt, UseTree,
    spanned::Spanned,
    visit::{self, Visit},
};

/// Scan the checked-out tree, including files not yet registered as Rust modules.
///
/// # Errors
///
/// Returns a path and the underlying failure for missing, unreadable or invalid inputs.
/// Also propagates errors writing diagnostics.
fn main() -> Result<ExitCode, Box<dyn Error>> {
    let mut sources = BTreeMap::new();
    for root in ["crates/app/src", "crates/roles/src", "crates/users/src"] {
        collect_sources(Path::new(root), &mut sources)?;
    }
    let tests = test_modules(&sources);
    let mut status = ExitCode::SUCCESS;
    for (file, syntax) in sources {
        if tests.contains(&file) || persistence(&file) {
            continue;
        }
        let mut checker = Checker {
            acceptance_module: file == Path::new("crates/users/src/invitations/acceptance.rs"),
            ..Checker::default()
        };
        checker.visit_file(&syntax);
        for violation in checker.violations {
            writeln!(io::stderr(), "{}:{violation}", file.display())?;
            status = ExitCode::FAILURE;
        }
    }
    Ok(status)
}

/// Trust the modules that persist accounts and grants under the domain actions' checks.
fn persistence(file: &Path) -> bool {
    file.starts_with("crates/users/src/repository") || file.starts_with("crates/roles/src/repository/postgres")
}

/// Exempt a declared file only when every way to include it is test-only.
/// Unreferenced files are checked even before their first `mod` declaration.
fn test_modules(sources: &BTreeMap<PathBuf, syn::File>) -> HashSet<PathBuf> {
    let mut parents = HashMap::new();
    for (path, file) in sources {
        let directory = path.parent().unwrap_or(Path::new(""));
        let base = if ["lib.rs", "main.rs", "mod.rs"].iter().any(|name| path.ends_with(name)) {
            directory.to_owned()
        } else {
            path.with_extension("")
        };
        module_files(
            &file.items,
            &base,
            directory,
            test_only(&file.attrs),
            &mut |child, test| {
                if sources.contains_key(&child) && !cargo_entry_point(&child) {
                    let origins = parents.entry(child).or_insert_with(Vec::new);
                    if !test {
                        origins.push(path);
                    }
                }
            },
        );
    }

    let mut tests = HashSet::new();
    loop {
        let previous = tests.len();
        for (file, origins) in &parents {
            if origins.iter().all(|origin| tests.contains(*origin)) {
                tests.insert(file.clone());
            }
        }
        if previous == tests.len() {
            return tests;
        }
    }
}

/// Cargo compiles these conventional library and binary roots independently.
fn cargo_entry_point(file: &Path) -> bool {
    file.ends_with("src/lib.rs")
        || file.ends_with("src/main.rs")
        || file.parent().is_some_and(|parent| parent.ends_with("src/bin"))
        || (file.ends_with("main.rs")
            && file
                .parent()
                .and_then(Path::parent)
                .is_some_and(|parent| parent.ends_with("src/bin")))
}

/// Resolve conventional module filenames and literal `#[path]` overrides.
/// Inline modules pass their test condition to all nested declarations.
fn module_files(items: &[Item], base: &Path, directory: &Path, test: bool, record: &mut impl FnMut(PathBuf, bool)) {
    for item in items {
        let Item::Mod(module) = item else { continue };
        let test = test || test_only(&module.attrs);
        let explicit = module.attrs.iter().find_map(|attr| module_path(directory, attr));
        let child = base.join(module.ident.to_string());
        if let Some((_, nested)) = &module.content {
            let folder = explicit.as_ref().unwrap_or(&child);
            module_files(nested, folder, folder, test, record);
        } else if let Some(path) = explicit {
            record(path, test);
        } else {
            record(child.with_extension("rs"), test);
            record(child.join("mod.rs"), test);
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
            let source = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            let syntax = syn::parse_file(&source)
                .map_err(|error| format!("{}:{}: {error}", path.display(), error.span().start().line))?;
            sources.insert(path, syntax);
        }
    }
    Ok(())
}

/// A single Rust source file's direct data access.
#[derive(Default)]
struct Checker {
    /// Explicit imports visible at the current call site.
    imports: HashMap<String, String>,
    /// Enclosing modules' aliases are accessible through explicit `super` paths.
    parents: Vec<HashMap<String, String>>,
    /// Only the acceptance module holds the invitation writer.
    acceptance_module: bool,
    /// The transaction-bound writer locks the pending account and consumes the validated invitation.
    invitation_writer: bool,
    /// Source locations, operations and proposed fixes.
    violations: Vec<String>,
}

impl Checker {
    /// Collect imports before walking a module, since their order does not matter in Rust.
    fn module(&mut self, items: &[Item]) {
        for item in items {
            if let Item::Use(import) = item
                && !test_only(&import.attrs)
            {
                self.import("", &import.tree);
            }
        }
        for item in items {
            self.visit_item(item);
        }
    }

    /// Flatten nested use groups and retain local names for renamed items and modules.
    fn import(&mut self, prefix: &str, tree: &UseTree) {
        let (name, alias) = match tree {
            UseTree::Path(path) => return self.import(&format!("{prefix}{}::", path.ident), &path.tree),
            UseTree::Group(group) => {
                for child in &group.items {
                    self.import(prefix, child);
                }
                return;
            }
            UseTree::Name(item) => (&item.ident, &item.ident),
            UseTree::Rename(item) => (&item.ident, &item.rename),
            UseTree::Glob(_) => return,
        };
        let target = format!("{prefix}{name}");
        let target = target.strip_suffix("::self").unwrap_or(&target);
        let local = if alias == "self" {
            target.rsplit("::").next().unwrap_or(target).to_owned()
        } else {
            alias.to_string()
        };
        self.imports.insert(local, target.to_owned());
    }

    /// Resolve leading aliases, bounding the search in case imports form a cycle.
    fn operation(&self, path: &syn::Path) -> String {
        let mut name = path
            .segments
            .iter()
            .map(|part| part.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        for scope in std::iter::once(&self.imports).chain(self.parents.iter().rev()) {
            for _ in 0..=scope.len() {
                if let Some(relative) = name.strip_prefix("self::") {
                    name = relative.to_owned();
                }
                let head = name.split_once("::").map_or(name.as_str(), |(head, _)| head);
                let Some(target) = scope.get(head) else { break };
                if head == target {
                    break;
                }
                name.replace_range(..head.len(), target);
            }
            let Some(parent) = name.strip_prefix("super::") else {
                break;
            };
            name = parent.to_owned();
        }
        name
    }

    /// Give callers the same actionable location in CI and in a local terminal.
    fn report(&mut self, span: Span, operation: &str) {
        let location = span.start();
        self.violations.push(format!(
            "{}:{}: direct data access via {operation}. Pass a permit and transaction to the action, \
             e.g. ListUsersAction for the approved page or GrantRoleAction for assignments.",
            location.line,
            location.column + 1
        ));
    }
}

/// Match test items, leaving conditions such as `cfg(not(test))` subject to the rule.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "test")
            || (attr.path().is_ident("cfg") && attr.parse_args::<syn::Ident>().is_ok_and(|flag| flag == "test"))
    })
}

/// Executor calls can use either a qualified path or method syntax.
fn executor_operation(name: &str) -> bool {
    matches!(
        name,
        "execute" | "execute_many" | "fetch" | "fetch_all" | "fetch_one" | "fetch_optional" | "fetch_many"
    )
}

/// Entry points that obtain account records or run SQL, independent of the table name.
fn storage_operation(path: &str) -> bool {
    let Some((owner, operation)) = path.rsplit_once("::") else {
        return false;
    };
    match owner {
        "db" | "laravel::db" => matches!(operation, "table" | "raw" | "query"),
        "kernel" => operation == "query_file",
        "sqlx" => operation == "query" || operation.starts_with("query_") || operation == "raw_sql",
        "sqlx::QueryBuilder" | "sqlx::query_builder::QueryBuilder" => matches!(operation, "new" | "with_arguments"),
        "sqlx::Executor" | "sqlx::prelude::Executor" | "Executor" => executor_operation(operation),
        _ if owner.ends_with("Transaction") || owner.ends_with("Connection") => {
            matches!(operation, "query" | "table") || executor_operation(operation)
        }
        "laravel::model" | "model" => matches!(operation, "create" | "update" | "save"),
        _ if owner == "User" || owner.ends_with("::User") => matches!(
            operation,
            "query"
                | "find"
                | "find_or_fail"
                | "all"
                | "get"
                | "first"
                | "first_or_fail"
                | "filter"
                | "select"
                | "latest"
                | "order_by"
                | "count"
                | "paginate"
                | "create"
                | "insert"
                | "update"
                | "delete"
                | "upsert"
                | "factory"
                | "first_or_create"
                | "update_or_create"
        ),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for Checker {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if !test_only(&file.attrs) {
            self.module(&file.items);
        }
    }

    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = match item {
            Item::Fn(function) => &function.attrs,
            Item::Mod(module) => &module.attrs,
            Item::Impl(implementation) => &implementation.attrs,
            Item::Const(value) => &value.attrs,
            Item::Static(value) => &value.attrs,
            Item::Macro(invocation) => &invocation.attrs,
            Item::Trait(definition) => &definition.attrs,
            _ => return visit::visit_item(self, item),
        };
        if !test_only(attrs) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let outer = self.invitation_writer;
        self.invitation_writer = self.acceptance_module
            && matches!(&*item.self_ty, syn::Type::Path(ty) if self.operation(&ty.path) == "InvitationAcceptance");
        visit::visit_item_impl(self, item);
        self.invitation_writer = outer;
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !test_only(&function.attrs) {
            let writer = self.invitation_writer;
            self.invitation_writer &= function.sig.ident == "prepare" || function.sig.ident == "activate";
            visit::visit_impl_item_fn(self, function);
            self.invitation_writer = writer;
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if let Some((_, items)) = &module.content {
            self.parents.push(std::mem::take(&mut self.imports));
            self.module(items);
            self.imports = self.parents.pop().unwrap_or_default();
        }
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let outer = self.imports.clone();
        for statement in &block.stmts {
            if let Stmt::Item(Item::Use(import)) = statement
                && !test_only(&import.attrs)
            {
                self.import("", &import.tree);
            }
        }
        visit::visit_block(self, block);
        self.imports = outer;
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(function) = &*call.func {
            let name = self.operation(&function.path);
            if storage_operation(&name) {
                self.report(function.span(), &format!("{name}()"));
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let receiver = match &*call.receiver {
            Expr::Path(path) => self.operation(&path.path),
            Expr::Field(field) => match &field.member {
                syn::Member::Named(name) => name.to_string(),
                syn::Member::Unnamed(_) => String::new(),
            },
            _ => String::new(),
        };
        let sql = match call.method.to_string().as_str() {
            "table" | "query" => !call.args.is_empty(),
            method if executor_operation(method) => {
                matches!(
                    receiver.as_str(),
                    "db" | "tx" | "transaction" | "conn" | "connection" | "pool"
                ) || matches!(call.args.first(), Some(Expr::Lit(literal)) if matches!(literal.lit, syn::Lit::Str(_)))
            }
            "save" | "delete" | "update" => matches!(receiver.as_str(), "user" | "account"),
            _ => false,
        };
        if sql {
            self.report(call.method.span(), &format!(".{}()", call.method));
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        let name = self.operation(&invocation.path);
        if self.invitation_writer && name == "kernel::query_file" {
            return;
        }
        if storage_operation(&name) {
            self.report(invocation.span(), &format!("{name}!"));
        }
    }
}
