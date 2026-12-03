<p align="center"><a href="https://laravel.com" target="_blank"><img src="https://raw.githubusercontent.com/laravel/art/master/logo-lockup/5%20SVG/2%20CMYK/1%20Full%20Color/laravel-logolockup-cmyk-red.svg" width="400" alt="Laravel Logo"></a></p>

## About Laravel

Laravel for Rust is a full-stack web framework built for ambitious applications. We believe building software should be a productive, rewarding experience from day one. Laravel gives you everything you need out of the box by handling the foundational pieces of modern web development, such as:

- [Simple, fast routing engine](https://laravel.com/rust/docs/routing).
- Modern frontends in React or Vue with [Inertia](https://laravel.com/rust/docs/inertia).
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

The Laravel application in `crates/app` owns the Inertia frontend. `crates/users` provides the endpoint for listing users and owns the user migrations. `crates/roles` owns role assignments, permission checks, and the role grant endpoint.

To add a permission, declare it on the action that requires it, register it in that package’s service provider, and add its key in a package migration. The roles package starts with an empty role catalog. This app creates `staff` and `manager` in its migrations, then grants `users.list` to `staff` and both `roles.grant` and `staff.create` to `manager`.

From the repository root, run `cargo test` to test the workspace or `cargo run -p app -- route:list` to list the application's routes. For frontend development, run `npm ci` and `npm run dev` from `crates/app`.

Staff invitations are stored with the new account. Run `cargo run -p app -- schedule:work` or invoke `schedule:run` every minute to deliver them. Configure `MAIL_MAILER` with a delivery transport such as `resend`. Invitations stay pending when the mailer writes to the application log. Keep the same `APP_KEY` available to the API and scheduler so the scheduler can decrypt queued codes.

## Local PostgreSQL

Run `docker compose up -d --wait` from the repository root to start PostgreSQL on `127.0.0.1:5433`. Use the `DATABASE_URL` from `crates/app/.env.example` in `crates/app/.env`. To open a SQL shell, run `docker compose exec postgres psql -U postgres -d laravel`.

Run `docker compose down` to stop the service. The named volume keeps your database for the next run.

## Learning Laravel

Laravel for Rust has extensive and thorough [documentation](https://laravel.com/rust/docs), making it a breeze to get started with the framework. If you're new to Laravel for Rust, start with the [installation guide](https://laravel.com/rust/docs/installation).

## Code of Conduct

In order to ensure that the Laravel community is welcoming to all, please review and abide by the [Code of Conduct](https://laravel.com/docs/contributions#code-of-conduct).

## Security Vulnerabilities

If you discover a security vulnerability within Laravel, please send an e-mail to Taylor Otwell via [taylor@laravel.com](mailto:taylor@laravel.com). All security vulnerabilities will be promptly addressed.

## License

Laravel for Rust is open-sourced software licensed under the [MIT license](https://opensource.org/licenses/MIT).
