set dotenv-filename := "crates/app/.env"
set positional-arguments := true

# List the available recipes.
default:
    @just --list

# Build and open documentation for every workspace crate, including private items.
docs:
    SQLX_OFFLINE=true cargo doc --workspace --no-deps --document-private-items --open

# Check production Rust sources for direct queries outside trusted persistence code.
check-data-access:
    cargo run --locked -p check-data-access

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
