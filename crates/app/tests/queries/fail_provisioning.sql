CREATE TABLE failure_point (step text PRIMARY KEY);

CREATE FUNCTION reject_insert() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF EXISTS (SELECT FROM public.failure_point WHERE step = TG_ARGV[0]) THEN
        RAISE EXCEPTION 'injected failure after %', TG_ARGV[0];
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER reject_insert AFTER INSERT ON tenants FOR EACH ROW EXECUTE FUNCTION reject_insert('tenant');
CREATE TRIGGER reject_insert AFTER INSERT ON tenancies FOR EACH ROW EXECUTE FUNCTION reject_insert('tenancy');
CREATE TRIGGER reject_insert AFTER INSERT ON tenant_roles FOR EACH ROW EXECUTE FUNCTION reject_insert('role');
CREATE TRIGGER reject_insert AFTER INSERT ON tenant_role_permissions FOR EACH ROW EXECUTE FUNCTION reject_insert('permission');
CREATE TRIGGER reject_insert AFTER INSERT ON tenancy_roles FOR EACH ROW EXECUTE FUNCTION reject_insert('assignment');
CREATE CONSTRAINT TRIGGER reject_commit AFTER INSERT ON tenancy_roles DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION reject_insert('commit');
