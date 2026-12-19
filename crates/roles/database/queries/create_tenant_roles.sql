SET LOCAL lock_timeout = '2s';

CREATE TABLE tenant_roles (
    tenant_id varchar(26) NOT NULL REFERENCES tenants(id),
    key varchar(255) NOT NULL,
    name varchar(255) NOT NULL,
    PRIMARY KEY (tenant_id, key)
);

CREATE TABLE tenant_role_permissions (
    tenant_id varchar(26) NOT NULL REFERENCES tenants(id),
    role varchar(255) NOT NULL,
    permission varchar(255) NOT NULL REFERENCES permissions(key),
    PRIMARY KEY (tenant_id, role, permission),
    FOREIGN KEY (tenant_id, role) REFERENCES tenant_roles(tenant_id, key)
);
CREATE INDEX tenant_permission_roles ON tenant_role_permissions (tenant_id, permission, role);

CREATE TABLE tenant_role_grant_rules (
    tenant_id varchar(26) NOT NULL REFERENCES tenants(id),
    source varchar(255) NOT NULL,
    target varchar(255) NOT NULL,
    PRIMARY KEY (tenant_id, source, target),
    FOREIGN KEY (tenant_id, source) REFERENCES tenant_roles(tenant_id, key),
    FOREIGN KEY (tenant_id, target) REFERENCES tenant_roles(tenant_id, key)
);
CREATE INDEX tenant_rule_targets ON tenant_role_grant_rules (tenant_id, target, source);

CREATE TABLE tenancy_roles (
    tenant_id varchar(26) NOT NULL REFERENCES tenants(id),
    tenancy_id varchar(26) NOT NULL,
    role varchar(255) NOT NULL,
    PRIMARY KEY (tenant_id, tenancy_id, role),
    FOREIGN KEY (tenant_id, tenancy_id) REFERENCES tenancies(tenant_id, id),
    FOREIGN KEY (tenant_id, role) REFERENCES tenant_roles(tenant_id, key)
);
CREATE INDEX tenant_role_holders ON tenancy_roles (tenant_id, role, tenancy_id);

DO $$
DECLARE
    relation regclass;
BEGIN
    FOREACH relation IN ARRAY ARRAY['tenant_roles', 'tenant_role_permissions',
                                   'tenant_role_grant_rules', 'tenancy_roles']::regclass[]
    LOOP
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', relation);
        EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', relation);
        EXECUTE format($policy$
            CREATE POLICY selected_tenant ON %s
            USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
            WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
        $policy$, relation);
    END LOOP;
END
$$;

-- Private to the owner. Provisioning and recovery must each supply a verified
-- local recipient and a fresh role key. No runtime login can call this directly.
CREATE PROCEDURE assign_tenant_manager(
    organisation text, recipient text, account text, role_key text, display_name text
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF organisation IS DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '') THEN
        RAISE EXCEPTION 'Wrong tenant for management grant';
    END IF;

    PERFORM FROM public.role_grant_tenancies
    WHERE tenant_id = organisation AND tenancy_id = recipient AND user_id = account
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Expected an eligible local tenancy';
    END IF;

    INSERT INTO public.tenant_roles (tenant_id, key, name) VALUES (organisation, role_key, display_name);
    IF NOT FOUND THEN RAISE EXCEPTION 'Management role was not created'; END IF;

    INSERT INTO public.tenant_role_permissions (tenant_id, role, permission)
    VALUES (organisation, role_key, 'roles.manage');
    IF NOT FOUND THEN RAISE EXCEPTION 'Management permission was not assigned'; END IF;

    INSERT INTO public.tenancy_roles (tenant_id, tenancy_id, role) VALUES (organisation, recipient, role_key);
    IF NOT FOUND THEN RAISE EXCEPTION 'Management role was not assigned'; END IF;
END
$$;

REVOKE EXECUTE ON PROCEDURE assign_tenant_manager(text, text, text, text, text) FROM PUBLIC;
