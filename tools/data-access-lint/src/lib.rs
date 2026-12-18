//! Keep direct and indirect database access in reviewed persistence code.
//!
//! Run `just setup-data-access` once, then `just check-data-access` from the repository
//! root. After checking for unregistered files, the recipe loads this library on the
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
//! Keep exceptions in `trusted`. Document the proof consumed by each new storage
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
    /// Database calls and function references outside storage, or exposed repository queries.
    pub PROTECTED_DATA_ACCESS,
    Deny,
    "database access outside reviewed persistence modules or a repository returning an executable query"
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

        if trusted(cx.tcx, expr, span, &access) {
            return;
        }
        if matches!(access, Access::Execution(_)) && receiver_has_storage_access(cx, expr) {
            return;
        }

        let label = match access {
            Access::KernelQuery => "kernel::query_file!",
            Access::Direct(ref label) | Access::Execution(ref label) => label,
        };
        cx.emit_span_lint(
            PROTECTED_DATA_ACCESS,
            span,
            DiagDecorator(|diag| {
                diag.primary_message(format!("direct data access via {label}"));
                diag.help(
                    "pass the permit and transaction to ListUsersAction for the approved page \
                     or GrantRoleAction for assignments",
                );
            }),
        );
    }
}

/// Only a checked kernel invocation can use the invitation writer exception.
enum Access {
    /// The same statement is checked by SQLx and executed on the Laravel transaction.
    KernelQuery,
    /// A query can be executed without its constructor appearing in this body.
    Execution(String),
    /// Any other entry point, with its canonical operation name for diagnostics.
    Direct(String),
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

/// Repositories persist data under their actions' permission checks.
/// The invitation writer may run checked queries when it locks and activates the
/// pending account in the transaction holding its approved grants.
fn trusted(tcx: TyCtxt<'_>, expr: &Expr<'_>, span: Span, access: &Access) -> bool {
    let Some(file) = library_file(tcx, span) else {
        return false;
    };
    // Laravel loads package migrations and development seeders into the library.
    if ["database/migrations", "database/seeders"]
        .iter()
        .any(|dir| file.parent() == Some(Path::new(dir)))
    {
        return true;
    }

    let name = path(tcx, tcx.parent_module(expr.hir_id).to_def_id());
    if repository(&name, &file) {
        return true;
    }

    let owner = expr.hir_id.owner.def_id.to_def_id();

    name == "users::invitations::acceptance"
        && file == Path::new("src/invitations/acceptance.rs")
        && matches!(access, Access::KernelQuery)
        && inherent_owner(tcx, owner)
            .is_some_and(|ty| path(tcx, ty) == "users::invitations::acceptance::InvitationAcceptance")
        && matches!(tcx.item_name(owner).as_str(), "prepare" | "activate")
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
                ("kernel", "query_file") => return Some(Access::KernelQuery),
                ("laravel_rust_database_macros", "query" | "raw") => "laravel::db",
                ("laravel_rust_model_macros", "create" | "update" | "save") => "laravel::model",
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
        ("laravel::db::builder", "table") => "laravel::db",
        ("laravel::db::connection::Connection", "table" | "query") => "Connection",
        ("laravel::db::transaction::Transaction", "query" | "table") => "Transaction",
        ("sqlx_core::query" | "sqlx_core::query_as" | "sqlx_core::query_scalar", _)
            if name.as_str().starts_with("query") =>
        {
            "sqlx"
        }
        ("sqlx_core::raw_sql", "raw_sql") => "sqlx",
        ("sqlx_core::statement::Statement", method) if method.starts_with("query") => "Statement",
        ("sqlx_core::query_builder::QueryBuilder", "new" | "with_arguments") => "QueryBuilder",
        ("sqlx_core::executor::Executor", method) if sqlx_execution(method) => "Executor",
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
