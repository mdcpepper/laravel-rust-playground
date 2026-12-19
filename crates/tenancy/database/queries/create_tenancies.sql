SET LOCAL lock_timeout = '2s';

CREATE UNIQUE INDEX current_tenancies ON tenancies (user_id, tenant_id) WHERE ended_at IS NULL;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
ALTER TABLE tenancies ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenancies FORCE ROW LEVEL SECURITY;

CREATE POLICY selected_tenant ON tenants
    USING (id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE POLICY selected_tenant ON tenancies
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- Only the migration owner executing the lookup can use the account exception.
CREATE POLICY discover_account ON tenancies FOR SELECT TO CURRENT_USER
    USING (user_id = NULLIF(current_setting('app.discovery_account', true), '') AND ended_at IS NULL);

CREATE POLICY discover_account ON tenants FOR SELECT TO CURRENT_USER
    USING (EXISTS (
        SELECT FROM public.tenancies t
        WHERE t.tenant_id = tenants.id AND t.ended_at IS NULL
          AND t.user_id = NULLIF(current_setting('app.discovery_account', true), '')
    ));

-- CALL returns one page and cannot be joined to a scan of the global account directory.
CREATE PROCEDURE discover_tenancies(
    account_id text, page_size bigint, page_offset bigint, OUT total bigint, OUT entries jsonb
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    previous_account text := current_setting('app.discovery_account', true);
BEGIN
    PERFORM set_config('app.discovery_account', account_id, true);

    WITH live AS (
        SELECT t.id, t.tenant_id
        FROM public.tenancies t JOIN public.active_users a ON a.id = t.user_id
        WHERE t.user_id = account_id AND t.ended_at IS NULL
    ), page AS (
        SELECT live.id, live.tenant_id, o.name
        FROM live JOIN public.tenants o ON o.id = live.tenant_id
        ORDER BY live.tenant_id
        LIMIT page_size OFFSET page_offset
    )
    SELECT (SELECT count(*) FROM live), coalesce(jsonb_agg(page ORDER BY tenant_id), '[]'::jsonb)
    INTO total, entries
    FROM page;

    PERFORM set_config('app.discovery_account', coalesce(previous_account, ''), true);
END
$$;

REVOKE EXECUTE ON PROCEDURE discover_tenancies(text, bigint, bigint) FROM PUBLIC;

-- Even privileged writes must start a new period after a tenancy ends.
CREATE FUNCTION preserve_tenancy_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'A tenancy cannot be reassigned or reopened' USING ERRCODE = '23514';
END
$$;

CREATE TRIGGER preserve_tenancy_identity AFTER UPDATE ON tenancies
FOR EACH ROW WHEN (
    (OLD.id, OLD.tenant_id, OLD.user_id) IS DISTINCT FROM (NEW.id, NEW.tenant_id, NEW.user_id)
    OR (OLD.ended_at IS NOT NULL AND NEW.ended_at IS NULL)
)
EXECUTE FUNCTION preserve_tenancy_identity();

-- Roles can lock an eligible recipient without reading account profiles or ended access.
CREATE VIEW role_grant_tenancies WITH (security_barrier = true) AS
    SELECT t.tenant_id, t.id AS tenancy_id, t.user_id, true AS eligible
    FROM tenancies t JOIN active_users a ON a.id = t.user_id
    WHERE t.tenant_id = NULLIF(current_setting('app.tenant_id', true), '') AND t.ended_at IS NULL;

-- Take the lock that blocks writes to the existing accounts table only at the end.
ALTER TABLE tenancies ADD CONSTRAINT tenancies_user_id_foreign
    FOREIGN KEY (user_id) REFERENCES users (id);
