SELECT rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication
    OR has_schema_privilege('public', 'CREATE')
    OR EXISTS (
        SELECT FROM pg_roles other
        WHERE other.rolname <> current_user
          AND (pg_has_role(other.oid, 'SET') OR pg_has_role(other.oid, 'USAGE'))
    )
    OR EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = 'public'::regnamespace AND relowner = runtime.oid
    )
    OR EXISTS (
        SELECT FROM pg_proc
        WHERE pronamespace = 'public'::regnamespace AND proname IN ('login_credentials', 'session_credentials', 'discover_tenancies')
          AND has_function_privilege(oid, 'EXECUTE')
          AND (prokind = 'f' OR runtime.rolname = 'laravel_worker')
    )
FROM pg_roles runtime WHERE rolname = current_user
