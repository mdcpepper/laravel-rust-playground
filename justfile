set dotenv-filename := "crates/app/.env"
set positional-arguments := true

# List the available recipes.
default:
    @just --list

local_migrator := "postgres://laravel_migrator:migrate@127.0.0.1:5433/laravel"
migrator := env("MIGRATION_DATABASE_URL", local_migrator)
worker := env("WORKER_DATABASE_URL", "postgres://laravel_worker:worker@127.0.0.1:5433/laravel")

# Provision the local development logins, migrate, then grant runtime access.
setup-database:
    env -u COMPOSE_PROJECT_NAME docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d laravel < crates/app/database/postgres/development.sql
    @MIGRATION_DATABASE_URL={{quote(local_migrator)}} just migrate
    env -u COMPOSE_PROJECT_NAME docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U laravel_migrator -d laravel < crates/app/database/postgres/grants.sql

# Run forward migrations as the schema owner.
migrate:
    @DATABASE_URL={{quote(migrator)}} SQLX_OFFLINE=true cargo run --locked -p app -- migrate --force

# Run the scheduler with the invitation worker login.
worker *args="schedule:work":
    @DATABASE_URL={{quote(worker)}} SQLX_OFFLINE=true cargo run --locked -p app -- "$@"

# Build and open documentation for every workspace crate, including private items.
docs:
    SQLX_OFFLINE=true cargo doc --workspace --no-deps --document-private-items --open

# Install Dylint and the compiler pinned by the standalone lint library.
setup-data-access:
    cargo install --locked --version 6.7.0 cargo-dylint dylint-link
    cd tools/data-access-lint && rustup toolchain install --no-self-update

# Check module registration and lint direct and indirect database access in production.
check-data-access:
    cargo run --locked -p check-data-access
    SQLX_OFFLINE=true cargo dylint --path tools/data-access-lint --fail-on-no-libraries --no-deps -- --locked --workspace --lib --bins

# Check access to permit issuance and credential storage from sibling modules.
check-permit-privacy:
    SQLX_OFFLINE=true python3 tests/check_privacy.py

# Regenerate workspace query metadata, or pass --check to verify it.
sqlx-prepare *args:
    @DATABASE_URL={{quote(migrator)}} cargo sqlx prepare --workspace "$@" -- --locked --workspace

# Run a Laravel command from the application directory.
[working-directory("crates/app")]
laravel *args:
    SQLX_OFFLINE=true laravel "$@"

# Verify all opted-in crates in the Cargo workspace.
verify:
    SQLX_OFFLINE=true cargo +1.100.0 verus verify --workspace --locked --fwd-verus-args-to roots -- --no-cheating
