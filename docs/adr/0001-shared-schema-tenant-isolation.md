# Isolate tenants in a shared PostgreSQL schema

Accepted on 2026-12-19.

## Context

An account can work in several organisations with one sign-in. The browser must discover current access before choosing an organisation. A missed query predicate could otherwise expose another tenant's data. A role or a stale tenancy ID must never restore access after someone leaves.

## Decision

Keep accounts and browser sessions global. Store tenants and tenancies in the same schema. Give each period of access its own ULID and enforce one live tenancy per tenant and account. Preserve ended periods so that an old target cannot silently refer to a new join. Use composite foreign keys for records that depend on a tenancy.

For tenant operations, verify the actor and the selected tenant in the application. Bind the tenant locally to each transaction, include it in queries and force row-level security on existing and proposed rows. An absent or empty selection exposes no rows. A database setting supplies a filter and confers no application authority.

Discovery has no selected tenant. The application passes the verified session account to a narrowly granted lookup. Its owner can read current tenancies for the duration of that lookup through account-specific policies. Ordinary application and worker logins cannot use those policies or scan the underlying tables. The roles package receives only the identifiers needed to lock an eligible recipient through a tenant-filtered view.

## Consequences

One schema lets PostgreSQL enforce references across domains and commit related changes atomically. Migrations run once for all organisations. Separate schemas or databases would make these operations and global discovery more complex, but would provide stronger operational separation and simpler per-tenant restores.

Tenants share capacity and the impact of migration mistakes. A privileged routine or view can defeat isolation if it trusts the caller's settings. Review its ownership, grants, search path and explicit predicates. Test with restricted logins and reuse a connection after both commit and rollback. The application must protect its database credentials because the lookup relies on it to authenticate the supplied account.
