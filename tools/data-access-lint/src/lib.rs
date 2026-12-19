//! Keep direct and indirect database access in reviewed persistence code.
//!
//! Run `just setup-data-access` once, then `just check-data-access` from the repository
//! root. After checking dependencies and source registration, the recipe loads this library on the
//! pinned nightly to check all workspace libraries and binaries. Rust excludes test items
//! before this pass. Run `cargo test --locked` in this directory to compile approved
//! and prohibited calls against the project's Laravel and SQLx APIs.
//!
//! The pass resolves function references and method owners after type checking.
//! Renaming a function, re-exporting it, taking a pointer or passing it as a
//! callback still exposes the original definition. A query built and executed in
//! one chain is reported at the constructor or macro invocation. When code obtains
//! a query elsewhere, the pass checks the Laravel or SQLx execution method at the use site.
//!
//! Adding a workspace member automatically checks its code and references to its
//! generated models from other crates. A library's `crate::repository` module and
//! its descendants may access data from `src/repository/`. In `roles`, only the
//! `repository::postgres` subtree under `src/repository/postgres/` qualifies. A
//! binary sharing the library's name or a file imported from outside that directory
//! with `#[path]` cannot claim the exception. Library modules directly under the
//! package's `database/migrations/` and `database/seeders/` may run setup queries.
//! The roles package also installs `database/tenant_migrations/` when its host
//! provides tenants and tenancies. These migrations require file-backed SQL too.
//!
//! Production queries must originate in `kernel::query_file!`, including in seeders.
//! Migrations may use file-backed SQL and schema builders. Only repositories in
//! `crates/<domain>/test-support` and `tests/postgres` may build fixture queries directly.
//!
//! Repository functions and methods with declared visibility beyond the repository
//! must execute queries internally and return domain data. The pass checks for
//! Laravel's `Builder` and `Query` and SQLx's `RawSql`, `Query`, `Map`, `QueryAs`
//! and `QueryScalar` in return types. This includes
//! aliases, `async fn` or `impl Future` outputs and nested `Option` or `Result` values.
//! A `pub(crate)` helper in a private submodule is still checked. Restrict it to the
//! repository if it only builds queries for other storage code. Laravel's model
//! and factory macros generate calls between their own methods. The pass skips
//! those generated calls and checks application references to the methods,
//! including references from another workspace member.
//!
//! Keep exceptions in `query_policy`. Document the proof consumed by each new storage
//! boundary and include a fixture that fails in adjacent code. Review what a permit
//! authorizes separately. This lint cannot trace a pointer after its identity has
//! been erased or inspect arbitrary wrappers for hidden queries. Review transaction
//! ownership, inactive configurations and database privileges separately.

#![feature(default_field_values, rustc_private)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_middle;
extern crate rustc_span;
extern crate rustc_structures;

#[path = "../../check-data-access/src/test_support.rs"]
mod test_support;

use rustc_errors::DiagDecorator;
use rustc_hir::{
    Body, Expr, ExprKind, FnDecl, Node,
    def::{DefKind, Res},
    def_id::{DefId, LocalDefId},
    intravisit::FnKind,
};
use rustc_lint::{LateContext, LateLintPass, LintContext};
use rustc_middle::ty::{self, Ty, TyCtxt};
use rustc_span::{Span, sym};
use rustc_structures::CrateType;
use std::path::{Path, PathBuf};

dylint_linting::declare_late_lint! {
    /// Database access outside storage, unchecked queries or exposed repository queries.
    pub PROTECTED_DATA_ACCESS,
    Deny,
    "database access outside reviewed persistence modules, queries bypassing kernel::query_file! or an exposed executable query"
}

impl<'tcx> LateLintPass<'tcx> for ProtectedDataAccess {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        kind: FnKind<'tcx>,
        decl: &'tcx FnDecl<'tcx>,
        _: &'tcx Body<'tcx>,
        span: Span,
        id: LocalDefId,
    ) {
        if matches!(kind, FnKind::Closure) {
            return;
        }

        let tcx = cx.tcx;

        let output = tcx.fn_sig(id).instantiate_identity().skip_binder().output();
        let output = tcx.get_impl_future_output_ty(output).unwrap_or(output);

        let Some(query) = returned_query(tcx, output) else {
            return;
        };

        let Some(file) = library_file(tcx, span.source_callsite()) else {
            return;
        };

        if !repository(&path(tcx, tcx.parent_module_from_def_id(id).to_def_id()), &file) {
            return;
        }

        if let ty::Visibility::Restricted(scope) = tcx.visibility(id)
            && repository(&path(tcx, scope.to_def_id()), &file)
        {
            return;
        }

        let name = tcx.item_name(id.to_def_id());

        if name.as_str() == "query" && generated_by_model(tcx, tcx.def_span(id)) {
            return;
        }

        let ty = tcx.item_name(query);

        cx.emit_span_lint(
            PROTECTED_DATA_ACCESS,
            decl.output.span().source_callsite(),
            DiagDecorator(|diag| {
                diag.primary_message(format!("direct data access via {name} returning {ty}"));
                diag.help("execute the query inside the repository and return domain data such as UsersPage");
            }),
        );
    }

    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        let Some((access, span)) = access(cx, expr) else {
            return;
        };

        // The model macro implements its own methods using other generated methods.
        if generated_by_model(cx.tcx, span) {
            return;
        }

        let span = span.source_callsite();

        if matches!(access, Access::Execution(_)) && receiver_has_storage_access(cx, expr) {
            return;
        }

        let policy = query_policy(cx.tcx, expr, span, &access);
        let label = access.label();

        let (message, help) = match policy {
            QueryPolicy::Forbidden => (
                format!("direct data access via {label}"),
                "pass the permit and transaction to ListUsersAction for the approved page \
                 or GrantRoleAction for assignments",
            ),
            QueryPolicy::Fixture => return,
            QueryPolicy::Checked if !matches!(access, Access::KernelQuery(_)) => (
                format!("{label} bypasses kernel::query_file!"),
                "use kernel::query_file! on the PostgreSQL transaction so SQLx checks the query",
            ),
            _ if file_backed(cx, expr, &access) => return,
            QueryPolicy::Migration => (
                format!("{label} requires a .sql file"),
                r#"pass include_str!("path.sql") directly to the migration query"#,
            ),
            QueryPolicy::Checked => (
                format!("{label} requires a .sql file"),
                "pass a literal .sql path to kernel::query_file!",
            ),
        };

        cx.emit_span_lint(
            PROTECTED_DATA_ACCESS,
            span,
            DiagDecorator(|diag| {
                diag.primary_message(message);
                diag.help(help);
            }),
        );
    }
}

/// Only a checked kernel invocation can use the invitation writer exception.
enum Access {
    /// The same statement is checked by SQLx and executed on the Laravel transaction.
    KernelQuery(Span),

    /// SQLx file macros take a path after an optional record type.
    FileQuery(String, Span, Prefix),

    /// Laravel generates the DDL for a migration schema builder.
    Schema(String),

    /// Connection configuration can specify startup SQL without opening a connection.
    Initialize,

    /// The SQL argument follows the receiver on methods and comes first on free functions.
    Sql(String, usize),

    /// A query can be executed without its constructor appearing in this body.
    Execution(String),

    /// Any other entry point, with its canonical operation name for diagnostics.
    Direct(String),
}

impl Access {
    /// Canonical operation name, even for aliases and re-exports.
    fn label(&self) -> &str {
        match self {
            Self::KernelQuery(_) => "kernel::query_file!",
            Self::Initialize => "ConnectionConfig::initialize",
            Self::Schema(label)
            | Self::FileQuery(label, ..)
            | Self::Sql(label, _)
            | Self::Direct(label)
            | Self::Execution(label) => label,
        }
    }
}

/// Cargo runs rustc from the workspace root. Match only the two fixture layouts,
/// since these dev dependencies compile as ordinary libraries without cfg(test).
fn test_package() -> bool {
    let (Ok(root), Some(manifest)) = (std::env::current_dir(), std::env::var_os("CARGO_MANIFEST_DIR")) else {
        return false;
    };
    let Ok(package) = Path::new(&manifest).strip_prefix(root) else {
        return false;
    };

    test_support::is_fixture_package(package)
}

/// Check the SQL source at construction. Never infer safety from the contents of a string.
fn file_backed(cx: &LateContext<'_>, expr: &Expr<'_>, access: &Access) -> bool {
    match access {
        Access::Execution(_) | Access::Schema(_) => true,
        Access::KernelQuery(span) => sql_path(cx, *span, Prefix::Transaction),
        Access::FileQuery(_, span, prefix) => sql_path(cx, *span, *prefix),
        Access::Direct(_) => false,
        Access::Initialize => includes_sql(cx, expr, 1),
        Access::Sql(_, index) => includes_sql(cx, expr, *index),
    }
}

/// A method call has an implicit receiver. In a fully qualified call it occupies slot zero.
fn includes_sql(cx: &LateContext<'_>, expr: &Expr<'_>, index: usize) -> bool {
    let arg = if let ExprKind::MethodCall(_, _, args, _) = expr.kind {
        args.first()
    } else if let Node::Expr(parent) = cx.tcx.parent_hir_node(expr.hir_id)
        && let ExprKind::Call(callee, args) = parent.kind
        && callee.hir_id == expr.hir_id
    {
        args.get(index)
    } else {
        None
    };

    arg.is_some_and(|arg| {
        arg.span.macro_backtrace().any(|expansion| {
            expansion.macro_def_id.is_some_and(|id| {
                cx.tcx.item_name(id).as_str() == "include_str" && cx.tcx.crate_name(id.krate).as_str() == "core"
            }) && sql_path(cx, expansion.call_site, Prefix::None)
        })
    })
}

/// Arguments preceding the path in each supported file macro.
#[derive(Clone, Copy)]
enum Prefix {
    None,
    Transaction,
    Record,
}

/// Expansion replaces the path with SQL text. Read the original invocation to check its extension.
fn sql_path(cx: &LateContext<'_>, span: Span, prefix: Prefix) -> bool {
    let Ok(source) = cx.sess().source_map().span_to_snippet(span) else {
        return false;
    };

    let Ok(call) = syn::parse_str::<syn::Macro>(&source) else {
        return false;
    };

    call.parse_body_with(|args: syn::parse::ParseStream<'_>| {
        match prefix {
            Prefix::None => {}
            Prefix::Transaction => {
                args.parse::<syn::Expr>()?;
                args.parse::<syn::Token![,]>()?;
            }
            Prefix::Record => {
                args.parse::<syn::Type>()?;
                args.parse::<syn::Token![,]>()?;
            }
        }

        let path = args.parse::<syn::LitStr>()?;
        args.parse::<proc_macro2::TokenStream>()?;

        Ok(path.value().ends_with(".sql"))
    })
    .unwrap_or(false)
}

/// Resolve the method or function path once, before coercion to a pointer or callback.
fn access<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> Option<(Access, Span)> {
    let (id, span) = match expr.kind {
        ExprKind::Path(path) => {
            let Res::Def(DefKind::Fn | DefKind::AssocFn, id) = cx.qpath_res(&path, expr.hir_id) else {
                return None;
            };
            (id, expr.span)
        }
        ExprKind::MethodCall(method, ..) => (
            cx.typeck_results().type_dependent_def_id(expr.hir_id)?,
            method.ident.span,
        ),
        _ => return None,
    };

    Some((storage_macro(cx.tcx, span).or_else(|| operation(cx.tcx, id))?, span))
}

/// Check for an earlier database operation in the receiver chain or first argument
/// of a call such as `Query::fetch_one(query(...), ...)`. Stop at locals and opaque calls.
fn receiver_has_storage_access<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> bool {
    let mut query = if let ExprKind::MethodCall(_, receiver, ..) = expr.kind {
        receiver
    } else if let Node::Expr(parent) = cx.tcx.parent_hir_node(expr.hir_id)
        && let ExprKind::Call(callee, [first, ..]) = parent.kind
        && callee.hir_id == expr.hir_id
    {
        first
    } else {
        return false;
    };

    loop {
        if storage_macro(cx.tcx, query.span).is_some() {
            return true;
        }

        match query.kind {
            ExprKind::Call(callee, _) => return access(cx, callee).is_some(),
            ExprKind::MethodCall(_, receiver, ..) if access(cx, query).is_none() => query = receiver,
            ExprKind::MethodCall(..) => return true,
            _ => return false,
        }
    }
}

/// Use the definition path, independent of local names and re-exports.
fn path(tcx: TyCtxt<'_>, id: DefId) -> String {
    format!(
        "{}{}",
        tcx.crate_name(id.krate),
        tcx.def_path(id).to_string_no_crate_verbose()
    )
}

/// The source location determines which query constructors are permitted.
enum QueryPolicy {
    /// Application code delegates database work to storage.
    Forbidden,

    /// Runtime queries must use the SQLx-checked kernel macro.
    Checked,

    /// Migrations run before the target schema exists.
    Migration,

    /// Test repositories set up state directly on the isolated test database.
    Fixture,
}

/// The invitation writer locks and activates the pending account in the transaction
/// holding its approved grants. Only its two checked operations have this exception.
fn query_policy(tcx: TyCtxt<'_>, expr: &Expr<'_>, span: Span, access: &Access) -> QueryPolicy {
    let Some(file) = library_file(tcx, span) else {
        return QueryPolicy::Forbidden;
    };

    let name = path(tcx, tcx.parent_module(expr.hir_id).to_def_id());

    if file.parent() == Some(Path::new("database/migrations"))
        || (name.starts_with("roles::") && file.parent() == Some(Path::new("database/tenant_migrations")))
    {
        return QueryPolicy::Migration;
    }

    if repository(&name, &file) {
        return if test_package() {
            QueryPolicy::Fixture
        } else {
            QueryPolicy::Checked
        };
    }

    if file.parent() == Some(Path::new("database/seeders")) || matches!(access, Access::Initialize) {
        return QueryPolicy::Checked;
    }

    let owner = expr.hir_id.owner.def_id.to_def_id();

    if name == "users::invitations::acceptance"
        && file == Path::new("src/invitations/acceptance.rs")
        && matches!(access, Access::KernelQuery(_))
        && inherent_owner(tcx, owner)
            .is_some_and(|ty| path(tcx, ty) == "users::invitations::acceptance::InvitationAcceptance")
        && matches!(tcx.item_name(owner).as_str(), "prepare" | "activate")
    {
        return QueryPolicy::Checked;
    }

    QueryPolicy::Forbidden
}

/// Match both the repository's module tree and its source directory.
fn repository(name: &str, file: &Path) -> bool {
    let mut segments = name.split("::");

    match (segments.next(), segments.next()) {
        (Some("roles"), Some("repository")) => {
            segments.next() == Some("postgres") && file.starts_with("src/repository/postgres")
        }
        (_, Some("repository")) => file.starts_with("src/repository"),
        _ => false,
    }
}

/// Resolve `#[path]` and symlinks so a trusted module cannot import an untrusted file.
fn library_file(tcx: TyCtxt<'_>, span: Span) -> Option<PathBuf> {
    // Cargo allows a binary and a library to share a crate name.
    if tcx.crate_types().contains(&CrateType::Executable) {
        return None;
    }

    let file = tcx.sess.source_map().span_to_filename(span).into_local_path()?;
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")?;

    Some(file.canonicalize().ok()?.strip_prefix(manifest).ok()?.to_owned())
}

/// Prefer the outer storage macro to its generated calls, including SQLx inside kernel.
fn storage_macro(tcx: TyCtxt<'_>, span: Span) -> Option<Access> {
    span.macro_backtrace()
        .filter_map(|expansion| {
            let id = expansion.macro_def_id?;
            let name = tcx.item_name(id);

            let label = match (tcx.crate_name(id.krate).as_str(), name.as_str()) {
                ("kernel", "query_file") => return Some(Access::KernelQuery(expansion.call_site)),
                ("laravel_rust_database_macros", "query" | "raw") => "laravel::db",
                ("laravel_rust_model_macros", "create" | "update" | "save") => "laravel::model",
                ("sqlx", n) if n.starts_with("query_file") => {
                    let prefix = if n.starts_with("query_file_as") {
                        Prefix::Record
                    } else {
                        Prefix::None
                    };

                    return Some(Access::FileQuery(format!("sqlx::{name}!"), expansion.call_site, prefix));
                }
                ("sqlx", "query") => "sqlx",
                ("sqlx", n) if n.starts_with("query_") => "sqlx",
                _ => return None,
            };

            Some(Access::Direct(format!("{label}::{name}!")))
        })
        .last()
}

/// Resolve the operation by its library and defining module, trait or inherent type.
fn operation(tcx: TyCtxt<'_>, id: DefId) -> Option<Access> {
    let owner = match tcx.def_kind(id) {
        DefKind::Fn => tcx.parent(id),
        DefKind::AssocFn => tcx.trait_of_assoc(id).or_else(|| inherent_owner(tcx, id))?,
        _ => return None,
    };

    let name = tcx.item_name(id);

    let label = match (path(tcx, owner).as_str(), name.as_str()) {
        ("laravel::config::database::ConnectionConfig", "initialize") => return Some(Access::Initialize),
        ("laravel::db::connection::Connection" | "laravel::db::transaction::Transaction", "query") => {
            return Some(Access::Sql(format!("{}::{name}", tcx.item_name(owner)), 1));
        }
        ("laravel::db::connection::Connection" | "laravel::db::transaction::Transaction", "schema") => {
            return Some(Access::Schema(format!("{}::{name}", tcx.item_name(owner))));
        }
        ("laravel::db::builder::Builder", "new") => "Builder",
        ("laravel::db::builder", "table") => "laravel::db",
        ("laravel::db::connection::Connection", "table") => "Connection",
        ("laravel::db::transaction::Transaction", "table") => "Transaction",
        ("sqlx_core::query" | "sqlx_core::query_as" | "sqlx_core::query_scalar", _)
            if name.as_str().starts_with("query") =>
        {
            return Some(Access::Sql(format!("sqlx::{name}"), 0));
        }
        ("sqlx_core::raw_sql", "raw_sql") => return Some(Access::Sql("sqlx::raw_sql".into(), 0)),
        ("sqlx_core::statement::Statement", method) if method.starts_with("query") => "Statement",
        (
            "sqlx_core::query_builder::QueryBuilder",
            "new" | "with_arguments" | "push" | "build" | "build_query_as" | "build_query_scalar",
        ) => "QueryBuilder",
        ("sqlx_core::executor::Executor", method)
            if sqlx_execution(method) || matches!(method, "prepare" | "prepare_with" | "describe") =>
        {
            return Some(Access::Sql(format!("Executor::{name}"), 1));
        }
        (owner_path, method)
            if (sqlx_query(owner_path) && sqlx_execution(method))
                || (laravel_query(owner_path) && laravel_execution(tcx, id, method)) =>
        {
            return Some(Access::Execution(format!("{}::{name}", tcx.item_name(owner))));
        }
        (owner_path, method) if model_method(tcx, id, owner_path, method) => {
            return Some(Access::Direct(format!("{}::{name}", tcx.item_name(owner))));
        }
        _ => return None,
    };

    Some(Access::Direct(format!("{label}::{name}")))
}

/// Laravel's table and model builders share a type. Raw queries use a separate type.
fn laravel_query(owner: &str) -> bool {
    matches!(owner, "laravel::db::builder::Builder" | "laravel::db::query::Query")
}

/// Execution returns an opaque future, a pinned boxed future or stream, or a
/// named awaitable for pagination and model writes. Builder refinements return builders.
fn laravel_execution(tcx: TyCtxt<'_>, id: DefId, method: &str) -> bool {
    let output = tcx.fn_sig(id).instantiate_identity().skip_binder().output();

    tcx.get_impl_future_output_ty(output).is_some()
        || output.ty_adt_def().is_some_and(|def| def.is_pin())
        || matches!(
            method,
            "paginate"
                | "simple_paginate"
                | "cursor_paginate"
                | "create"
                | "create_many"
                | "update"
                | "increment"
                | "decrement"
        )
}

/// SQLx exposes statement execution on both the executor trait and query objects.
fn sqlx_execution(method: &str) -> bool {
    matches!(
        method,
        "execute" | "execute_many" | "fetch" | "fetch_all" | "fetch_one" | "fetch_optional" | "fetch_many"
    )
}

/// SQLx types with inherent methods for executing a statement against an executor.
fn sqlx_query(owner: &str) -> bool {
    matches!(
        owner,
        "sqlx_core::raw_sql::RawSql"
            | "sqlx_core::query::Query"
            | "sqlx_core::query::Map"
            | "sqlx_core::query_as::QueryAs"
            | "sqlx_core::query_scalar::QueryScalar"
    )
}

/// Inspect concrete query returns, including standard optional or fallible results.
fn returned_query<'tcx>(tcx: TyCtxt<'tcx>, output: Ty<'tcx>) -> Option<DefId> {
    let ty::Adt(def, args) = *output.kind() else {
        return None;
    };

    let id = def.did();

    if tcx.is_diagnostic_item(sym::Option, id) || tcx.is_diagnostic_item(sym::Result, id) {
        return args.types().find_map(|ty| returned_query(tcx, ty));
    }

    let owner = path(tcx, id);

    (laravel_query(&owner) || sqlx_query(&owner)).then_some(id)
}

/// Check the guard identity and Laravel-generated model methods, independent of aliases.
fn model_method(tcx: TyCtxt<'_>, id: DefId, owner: &str, name: &str) -> bool {
    matches!(
        name,
        "query"
            | "find"
            | "find_or_fail"
            | "find_many"
            | "all"
            | "get"
            | "first"
            | "first_or_fail"
            | "first_where"
            | "filter"
            | "select"
            | "latest"
            | "order_by"
            | "count"
            | "paginate"
            | "create"
            | "insert"
            | "update"
            | "update_values"
            | "save"
            | "delete"
            | "delete_quietly"
            | "destroy"
            | "upsert"
            | "factory"
            | "first_or_create"
            | "update_or_create"
            | "increment"
            | "decrement"
            | "refresh"
            | "fresh"
            | "load"
            | "load_missing"
            | "load_count"
            | "load_exists"
    ) && (owner == "users::repository::authentication::user::User" || generated_by_model(tcx, tcx.def_span(id)))
}

/// Identify methods emitted by Laravel, independent of the application's model name.
fn generated_by_model(tcx: TyCtxt<'_>, span: Span) -> bool {
    span.macro_backtrace()
        .filter_map(|expansion| expansion.macro_def_id)
        .any(|id| {
            matches!(
                path(tcx, id).as_str(),
                "laravel_rust_model_macros::model" | "laravel_rust_model_macros::factory"
            )
        })
}

/// Resolve an inherent method to its defining type, including calls through aliases.
fn inherent_owner(tcx: TyCtxt<'_>, id: DefId) -> Option<DefId> {
    let implementation = tcx.inherent_impl_of_assoc(id)?;

    Some(
        tcx.type_of(implementation)
            .instantiate_identity()
            .skip_normalization()
            .ty_adt_def()?
            .did(),
    )
}
