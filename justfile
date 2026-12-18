set dotenv-filename := "crates/app/.env"
set positional-arguments := true

# List the available recipes.
default:
    @just --list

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
    SQLX_OFFLINE=true cargo dylint --path tools/data-access-lint --fail-on-no-libraries --no-deps -p app -p roles -p users -- --locked --lib --bins

# Check access to permit issuance and credential storage from sibling modules.
check-permit-privacy:
    SQLX_OFFLINE=true python3 tests/check_privacy.py

# Regenerate the users and roles query metadata, or pass --check to verify it.
sqlx-prepare *args:
    cargo sqlx prepare --workspace "$@" -- --locked -p users -p roles

# Run a Laravel command from the application directory.
[working-directory("crates/app")]
laravel *args:
    SQLX_OFFLINE=true laravel "$@"

# Verify all opted-in crates in the Cargo workspace.
verify:
    SQLX_OFFLINE=true cargo +1.100.0 verus verify --workspace --locked --fwd-verus-args-to roots -- --no-cheating
