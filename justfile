set dotenv-filename := "crates/http-json-api/.env"
set positional-arguments := true

# List the available recipes.
default:
    @just --list

# Regenerate the users and roles query metadata, or pass --check to verify it.
sqlx-prepare *args:
    cargo sqlx prepare --workspace "$@" -- --locked -p users -p roles

# Run a Laravel command from the application directory.
[working-directory("crates/http-json-api")]
laravel *args:
    SQLX_OFFLINE=true laravel "$@"
