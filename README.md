<p align="center"><a href="https://laravel.com" target="_blank"><img src="https://raw.githubusercontent.com/laravel/art/master/logo-lockup/5%20SVG/2%20CMYK/1%20Full%20Color/laravel-logolockup-cmyk-red.svg" width="400" alt="Laravel Logo"></a></p>

## About Laravel

Laravel for Rust is a full-stack web framework built for ambitious applications. We believe building software should be a productive, rewarding experience from day one. Laravel gives you everything you need out of the box by handling the foundational pieces of modern web development, such as:

- [Simple, fast routing engine](https://laravel.com/rust/docs/routing).
- Expressive [request validation](https://laravel.com/rust/docs/validation).
- Multiple back-ends for [session](https://laravel.com/rust/docs/session) and [cache](https://laravel.com/rust/docs/cache) storage.
- Expressive, intuitive [database ORM](https://laravel.com/rust/docs/models).
- Database agnostic [schema migrations](https://laravel.com/rust/docs/migrations).
- [Robust background job processing](https://laravel.com/rust/docs/queues).
- [Concurrent task management](https://laravel.com/rust/docs/tasks).
- [Durable, fault-tolerant workflows](https://laravel.com/rust/docs/workflows).
- [Real-time event broadcasting](https://laravel.com/rust/docs/broadcasting).

Laravel is accessible, powerful, and provides tools required for large, robust applications.

## Workspace

The Laravel application in `crates/app` serves a JSON API, configures session authentication, and exposes the health check at `/up`. `crates/users` provides the endpoint for listing users and owns the user migrations. `crates/tenancy` owns organisations and discovery of the signed-in account’s current tenancies. `crates/roles` owns role assignments, permission checks, and the role grant endpoint.

Browse the [Rust documentation](https://mdcpepper.github.io/laravel-rust-playground/app/) and [Stoplight API reference](https://mdcpepper.github.io/laravel-rust-playground/api/docs/) on GitHub Pages.

Locally, open `/api/docs` for the Stoplight API reference. The `api-docs` crate serves the combined users, tenancy and roles OpenAPI document at `/api/docs/openapi.json`.

To add a permission, declare it on the action that requires it, register it in that package’s service provider, and add its key in a package migration. The app starts with an empty role catalog.

Run `cargo run -p app -- route:list` from the repository root to list the application's routes.

## Tests

Start Docker and run `cargo test` from the repository root. Testcontainers starts PostgreSQL 18 on a dynamic port and removes it after use. Laravel gives each test an isolated database. The tests do not require Docker Compose.

If Docker uses a nonstandard socket, such as OrbStack's, run `export DOCKER_HOST="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"` before testing.

Account invitations created through `POST /api/invitations` are stored with the new account. Recipients accept the emailed code at `POST /api/invitations/accept`. Run `just worker` or invoke `just worker schedule:run` every minute to deliver invitations. Configure `MAIL_MAILER` with a delivery transport such as `resend`. Invitation delivery stays queued when a log mailer is configured. Keep the same `APP_KEY` available to the API and scheduler so the scheduler can decrypt queued codes.

## Check protected data access

Install the lint tools from the workspace root, then run the same check as CI. The lint has its own pinned nightly toolchain. The application stays on stable Rust.

```sh
just setup-data-access
just check-data-access
```

## Verify workspace proofs

Run `just verify` from the workspace root. Install Rust with `rustup toolchain install 1.100.0`, unpack the [Verus 0.2026.11.22.1ce6a59 release](https://github.com/verus-lang/verus/releases/tag/release%2F0.2026.11.22.1ce6a59) for your platform, and add the directory containing `cargo-verus` and `verus` to your `PATH`.

Cargo Verus checks every workspace crate that declares `verify = true` under `[package.metadata.verus]`. Add new proofs as ordinary Rust modules in an opted-in crate. CI runs the same recipe with `--no-cheating`.

## Local PostgreSQL

Start with a fresh PostgreSQL 18 database. Run these commands from the workspace root.

```sh
docker compose up -d --wait
just setup-database
```

Use the application `DATABASE_URL` from [crates/app/.env.example](crates/app/.env.example) in `crates/app/.env`. Update existing local files that still connect as `postgres`. The development passwords are for local Compose and disposable CI databases only.

| Login | Use |
| --- | --- |
| `laravel_app` | HTTP requests, database sessions and rate limits on `127.0.0.1:5433` |
| `laravel_worker` | Invitation delivery via `just worker` |
| `laravel_operator` | Tenant provisioning only |
| `laravel_migrator` | Schema ownership, `just migrate` and `just sqlx-prepare --check` |

Rerun `just setup-database` after pulling migrations or grant changes. Run `cargo test -p app --test global_accounts --test tenancies --test provisioning` to test the restricted logins on a separate PostgreSQL container. See the [application configuration guide](crates/app/src/config/mod.rs) for deployment credentials.

Run `docker compose down` to stop the service. The named volume keeps your database for the next run.

## Learning Laravel

Laravel for Rust has extensive and thorough [documentation](https://laravel.com/rust/docs), making it a breeze to get started with the framework. If you're new to Laravel for Rust, start with the [installation guide](https://laravel.com/rust/docs/installation).

## Code of Conduct

In order to ensure that the Laravel community is welcoming to all, please review and abide by the [Code of Conduct](https://laravel.com/docs/contributions#code-of-conduct).

## Security Vulnerabilities

If you discover a security vulnerability within Laravel, please send an e-mail to Taylor Otwell via [taylor@laravel.com](mailto:taylor@laravel.com). All security vulnerabilities will be promptly addressed.

## License

Laravel for Rust is open-sourced software licensed under the [MIT license](https://opensource.org/licenses/MIT).
