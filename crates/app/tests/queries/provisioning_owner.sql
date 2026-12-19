ALTER TABLE tenants OWNER TO laravel_migrator;
ALTER TABLE tenancies OWNER TO laravel_migrator;
ALTER TABLE tenant_roles OWNER TO laravel_migrator;
ALTER TABLE tenant_role_permissions OWNER TO laravel_migrator;
ALTER TABLE tenant_role_grant_rules OWNER TO laravel_migrator;
ALTER TABLE tenancy_roles OWNER TO laravel_migrator;

ALTER TABLE users OWNER TO laravel_migrator;
ALTER VIEW active_users OWNER TO laravel_migrator;
ALTER VIEW role_grant_recipients OWNER TO laravel_migrator;
ALTER VIEW role_grant_tenancies OWNER TO laravel_migrator;
ALTER PROCEDURE provision_tenant(text, text, text, text, timestamp) OWNER TO laravel_migrator;
ALTER PROCEDURE assign_tenant_manager(text, text, text, text, text) OWNER TO laravel_migrator;
