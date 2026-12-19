-- Local Compose, CI and disposable test clusters only.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'laravel_migrator') THEN
        CREATE ROLE laravel_migrator LOGIN PASSWORD 'migrate';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'laravel_app') THEN
        CREATE ROLE laravel_app LOGIN PASSWORD 'web';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'laravel_operator') THEN
        CREATE ROLE laravel_operator LOGIN PASSWORD 'operator';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'laravel_worker') THEN
        CREATE ROLE laravel_worker LOGIN PASSWORD 'worker';
    END IF;
END
$$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CREATE ON SCHEMA public TO laravel_migrator;
