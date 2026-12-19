ALTER TABLE users ADD COLUMN requires_invitation boolean NOT NULL DEFAULT false;

UPDATE users SET requires_invitation = true
WHERE EXISTS (SELECT FROM invitations WHERE user_id = users.id);

ALTER TABLE users ADD COLUMN is_pending boolean
    GENERATED ALWAYS AS (requires_invitation AND invitation_accepted_at IS NULL) STORED;

CREATE OR REPLACE VIEW active_users AS
    SELECT id, name, email FROM users
    WHERE NOT is_pending;

-- FOR SHARE needs an UPDATE grant. Grant it on a computed field so IDs stay read-only.
CREATE OR REPLACE VIEW role_grant_recipients AS
    SELECT id, true AS eligible FROM active_users;

-- CALL returns a single record and cannot be joined to a directory scan.
CREATE PROCEDURE login_credentials(address text, OUT id text, OUT password text, OUT remember_token text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    SELECT u.id, u.password, u.remember_token INTO id, password, remember_token
    FROM public.users u JOIN public.active_users a ON a.id = u.id
    WHERE public.normalized_user_email(u.email) COLLATE pg_unicode_fast = public.normalized_user_email(address);
END
$$;

CREATE PROCEDURE session_credentials(account_id text, OUT id text, OUT password text, OUT remember_token text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    SELECT u.id, u.password, u.remember_token INTO id, password, remember_token
    FROM public.users u JOIN public.active_users a ON a.id = u.id
    WHERE u.id = account_id;
END
$$;

REVOKE EXECUTE ON PROCEDURE login_credentials(text), session_credentials(text) FROM PUBLIC;
