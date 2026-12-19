# Laravel for Rust JSON API

## Project Layout

The root is a virtual Cargo workspace.

| Crate | Responsibility |
| --- | --- |
| `crates/app/` | Hosts the API. `src/app.rs` composes providers, auth, routing, and middleware. Application configuration lives in `src/config/`, commands and schedules in `src/console/`, and infrastructure migrations in `database/migrations/`. |
| `crates/api-docs/` | Combines the domain OpenAPI documents and serves the Stoplight reference at `/api/docs`. |
| `crates/users/` | Owns accounts, registration, user listing, and invitations, together with their endpoints and migrations. |
| `crates/tenancy/` | Owns tenants, periods of account access, and tenancy discovery. |
| `crates/roles/` | Owns role assignments, the permission catalog, authorization permits, and the role-grant endpoint. |
| `crates/kernel/` | Holds infrastructure shared by domain crates, such as the PostgreSQL transaction adapter in `src/database.rs`. |

## Conventions

### Implementing a feature

- Create a workspace crate under `crates/` for a new domain area. Cargo includes direct children of `crates/` automatically. Register its `ServiceProvider` in `crates/app/src/app.rs`. The provider registers the domain's actions, API routes, and migrations. Features within an established domain belong in the crate that owns its data and rules.
- Start with the actor, the operation, its result, and what must remain true on failure. Implement one operation through its normal entry point and add the pieces it needs. Check sibling files for local patterns and use `writing-laravel-rust-apps` to consult the installed framework docs before choosing Laravel APIs.
- Give each business rule one implementation. Use a model method or domain function for a focused operation and a uniquely named action struct for an operation called by a handler, command, or job. Inject actions with `Inject<T>` and call their `.execute()` method. Keep repositories private and re-export the types other crates need from the crate root.
- When storage needs both PostgreSQL and mock implementations, use a repository trait and static dispatch. Give each action one type parameter per repository it uses, with its PostgreSQL implementation as the default. Async trait methods return `impl Future<Output = laravel::Result<T>> + Send`. Avoid repository trait objects and enums that forward each method through a `match`.
- Use clear domain names, short cohesive functions, and shallow control flow. Keep a model's factory and policy with its model. Group related events or listeners until their responsibilities justify separate modules. Reserve implementation comments for non-obvious decisions.

### JSON API design

- Use resource actions such as `index`, `show`, `store`, `update`, and `destroy`. Model other actions as sub-resources. For example, `POST /projects/{project}/archive` could map to `ProjectArchives::store` and call `projects::archive`. A command that archives a project can call the same domain operation.
- Define HTTP handlers as associated functions on a resource type such as `Users<S>`. In `ServiceProvider::register`, bind the injected action and register the matching handler, such as `Users::<ListUsersAction<R>>::index`. Use the same registration for production and tests. See `crates/users/src/provider.rs`.
- When other crates need a route URL, expose a concrete alias such as `pub type Users = list::Users<crate::ListUsersAction>;` in `http::handlers`. This lets `route!(Users::index)` name the registered handler without a forwarding function or public repository types. Keep internal actions crate-private.
- Define which fields a client may supply. Obtain the actor from authentication and the target from the route. Carry domain types such as `Ulid`, `UserEmail`, and `RoleKey` through action calls.
- Select public JSON fields explicitly in `src/http/resources/`. Use `src/http/responses/` when a result determines the status code or needs a pagination envelope. Define what a repeated write returns. For example, granting a role returns `201` for a new assignment and `200` for an existing one.

### Stoplight API reference

- Document every new or changed endpoint for integrators. Set an explicit `summary` and `description` in `#[utoipa::path]`. Explain what to send, required permissions and scopes, and what to expect on success or retry. Keep implementation details and headings such as `# Errors` in Rustdoc. Describe failures under their HTTP status codes in `responses`.
- Register the operation in the owning crate's OpenAPI document. For a new domain, merge its document in [api-docs](crates/api-docs/src/lib.rs). Write schema descriptions for clients with `#[schema(description = ...)]`.
- Provide a realistic JSON example for each request body and for every success and error response that returns a body. Omit body schemas and examples for empty requests and responses such as `204`. Follow [registration](crates/users/src/http/handlers/registrations.rs) and use `PageSchema::example` for [paginated responses](crates/roles/src/http/handlers/permissions.rs).
- Match examples to actual HTTP responses. Use the [shared error schemas](crates/kernel/src/api_errors.rs) and choose a field and message the endpoint can return for each `422` example. Run `cargo test -p app --test api_docs` and check the request and response examples in Stoplight.

### Authorization and persistence

- Declare each permission as a `PERMISSION` constant on the action, register it in the owning provider, and add its key in a forward package migration. Fresh installs have an empty role catalog and grant no permissions to accounts. Use explicit role fixtures in tests. Authorize against permission keys so custom and renamed roles work.
- Require an action-specific `Permit<P>` for protected operations exposed across crates. Bind it to the approved actor and target. Recheck permission in the transaction that uses it, and lock the supporting grant for protected writes. On protected endpoints, return authorization denials before field-validation errors.
- Repository-backed actions take the caller's `&mut Transaction<'_>`. Open the transaction in the handler, command, or job and pass it through actions that must succeed together. If external delivery must survive a restart, store the pending work in that transaction, deliver after commit, and record completion after acknowledgement.
- Keep queries, query constructors and model writes inside storage. Handlers, actions, jobs and commands work with domain results such as `UsersPage`. Follow the [directory handler](crates/users/src/http/handlers/list.rs), which calls `ListUsersAction` with the approved page in `reader.permit()` and the caller's transaction.
- Keep database access in a library's top-level `crate::repository` module and its descendants under `src/repository/`. In `roles`, use only `roles::repository::postgres` and its descendants under `src/repository/postgres/`. New repositories following this convention need no lint configuration. Review the authorization checks they rely on. The transaction-bound [invitation writer](crates/users/src/invitations/acceptance.rs) also uses checked queries to lock and activate the pending account. For exceptions, document the proof in the [Dylint rule](tools/data-access-lint/src/lib.rs) and add a [compiler fixture](tools/data-access-lint/tests/compiler.rs) showing that adjacent code is still checked.
- Enforce uniqueness and referential integrity in PostgreSQL. Translate expected constraint violations into field errors or HTTP statuses and propagate unexpected storage errors. Keep reusable SQL in the owning crate's `database/queries/`. Check the transaction driver with `kernel::database::postgres_transaction`. Use `kernel::query_file!` to check repository SQL with SQLx at compile time and execute it on the same Laravel transaction.
- Keep `ACCESS EXCLUSIVE` locks on existing tables and views as short as possible. PostgreSQL holds these locks until the transaction ends, blocking reads and writes. Prefer schema changes that avoid table rewrites. Run backfills and other slow work in separate forward migrations, keeping each intermediate schema safe. When changes must commit together, take the exclusive lock as late as possible.

### Test fixtures and hosts

Keep fixtures with the domain that owns the data. Reserve the workspace root `tests/` for shared infrastructure such as [PostgreSQL](tests/postgres/) and workspace checks such as [permit privacy](tests/check_privacy.py). Do not mirror the domain crates there.

| Who uses the helper? | Where it belongs |
| --- | --- |
| One test module | In that module. |
| Unit tests in one package | In a private `#[cfg(test)]` module such as `src/testing.rs`. |
| Integration tests in one package | In that package's `tests/common/`. If unit tests also need it, include the same module with `#[path]` from `src/testing.rs`, as [roles](crates/roles/src/testing.rs) does with its [fixtures](crates/roles/tests/common/fixtures.rs). |
| Tests in multiple packages | Create `crates/<domain>/test-support/` only when a second package needs the same fixtures. See [accounts](crates/users/test-support/) and [tenants](crates/tenancy/test-support/). |

- Cargo includes `crates/*/test-support` automatically. Declare the path in `[workspace.dependencies]` and consume it only through `[dev-dependencies]`. `just check-data-access` rejects normal and build dependencies on these crates and `tests/postgres`, including optional and target-specific dependencies. Keep test helpers out of production APIs.
- Dylint allows inline fixture queries in the `crate::repository` modules under `src/repository/` of these support crates and `tests/postgres`. Return fixture data and keep executable queries inside the repository.
- Let each test host install only the providers it needs. For example, [tenancy discovery](crates/tenancy/tests/discovery.rs) installs the tenancy provider itself so the [users host](crates/users/tests/common/host/mod.rs) stays independent of tenancy. Keep application grants, sessions, and cross-package scenarios in `crates/app/tests/`.

### Tests and documentation

- Exercise endpoints with HTTP feature tests and assert both the response and the resulting state. Cover failure cases implied by the operation, such as a denied write leaving the target untouched or a second write failing and rolling back the first.
- Use real PostgreSQL transactions for constraints, locking, and rollback. Use subsystem fakes or test-only repository mocks for controlled failures. Test jobs, listeners, and scheduled work directly.
- Select mock repository types in the test host's provider. Each action owns its mock instance. `app.swap` must supply the same concrete type that the handler injects. Use that specialization in `route!` too. See `mock_invitations_app` in `crates/users/src/testing.rs` for a test host that keeps account writes in PostgreSQL.
- Document Rust modules and private items as well as public APIs. Include `# Errors` and `# Panics` where applicable. Use a `compile_fail` doctest for restrictions enforced by the type system, such as requiring the correct permit for an operation.
- Keep the README focused on the workspace overview and setup. Put feature contracts, examples and operator instructions in Rustdoc on the owning module or item. Guides and examples can live alongside the private implementations they explain. Link to guides from the crate overview and verify them with `just docs`.

## Commands

- Run workspace tests with `cargo test`, or filter by test name with `cargo test <name>`.
- Run `just docs` from the workspace root to build and open Rustdoc for all crates, including private items.
- Run app commands with `cargo run -p app -- <command>` from the workspace root or `laravel <command>` from `crates/app/`.
- Format with `cargo fmt` and lint with `cargo clippy --all-targets -- -D warnings`.
- [Install Dylint](README.md#check-protected-data-access) and run `just check-data-access` as CI does. Register every Rust file in each workspace package’s `src` tree, including test modules. Dylint checks resolved calls, references to database functions and repository APIs that return executable Laravel or SQLx queries. Review inactive configurations, callbacks with unknown targets, database privileges and whether each operation checks the right actor, credential and target.
- After changing a checked query or its schema, regenerate the SQLx metadata with `just sqlx-prepare` and verify it with `just sqlx-prepare --check`.

## Agent Skills

Load the relevant skill under `.agents/skills/` for each area.

- `writing-laravel-rust-apps` — Locating version-matched framework docs, application structure, resource handlers, action functions, and Rust style.
- `database-and-models` — Models, typed queries, relationships, forward-only migrations, schema builder, and factories.
- `validation-and-input` — Typed request bodies (`Valid<T>`), query structs (`Query<T>`), authorization hooks, and custom rules.
- `auth-and-authorization` — Session/request authentication, `#[policy]` structs, and permission checks.
- `queues-and-workflows` — Queued jobs, durable workflows, events, listeners, and scheduled tasks.
- `testing-laravel-rust-apps` — Writing feature tests, database/factory/seeder setup, faking subsystems, and testing jobs and scheduled code directly.

### Issue tracker

Track specs and issues as Markdown files under `.scratch/`. See `docs/agents/issue-tracker.md`.

### Triage labels

Use the five default triage labels in each issue’s `Status:` line. See `docs/agents/triage-labels.md`.

### Domain docs

All crates share the root `GLOSSARY.md` and `docs/adr/`. See `docs/agents/domain.md`.
