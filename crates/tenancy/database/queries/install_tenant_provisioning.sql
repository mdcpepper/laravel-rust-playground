-- Only this entry point can spend provisioning authority. A duplicate ID or
-- a skipped insert must fail before the private role writer sees the target.
CREATE PROCEDURE provision_tenant(
    organisation text, display_name text, recipient text, account text, created timestamp
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF organisation IS DISTINCT FROM NULLIF(current_setting('app.tenant_id', true), '') THEN
        RAISE EXCEPTION 'Wrong tenant for provisioning';
    END IF;

    PERFORM FROM public.role_grant_recipients WHERE id = account FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Account does not exist or has a pending invitation.';
    END IF;

    INSERT INTO public.tenants (id, name, created_at, updated_at)
    VALUES (organisation, display_name, created, created);
    IF NOT FOUND THEN RAISE EXCEPTION 'Tenant was not created'; END IF;

    INSERT INTO public.tenancies (tenant_id, id, user_id, created_at, updated_at)
    VALUES (organisation, recipient, account, created, created);
    IF NOT FOUND THEN RAISE EXCEPTION 'Tenancy was not created'; END IF;

    CALL public.assign_tenant_manager(organisation, recipient, account, 'manager', 'Role manager');
END
$$;

REVOKE EXECUTE ON PROCEDURE provision_tenant(text, text, text, text, timestamp) FROM PUBLIC;
