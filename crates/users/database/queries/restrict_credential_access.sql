CREATE OR REPLACE FUNCTION token_for_digest(secret_digest bytea) RETURNS text
LANGUAGE sql STABLE STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
RETURN (SELECT id::text FROM public.personal_access_tokens WHERE digest = secret_digest);

-- Only a locked, matching code can expose a grant through activating_role_invitations.
CREATE OR REPLACE FUNCTION lock_invited_account(code_digest bytea, checked_at timestamp)
RETURNS SETOF text
LANGUAGE sql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    WITH pending AS (
        SELECT u.id
        FROM public.users u JOIN public.invitations i ON i.user_id = u.id
        WHERE i.token_hash = code_digest AND i.expires_at > checked_at
            AND i.inviter_id IS NOT NULL AND u.email = i.email
            AND u.is_pending
        FOR UPDATE OF u, i
    )
    UPDATE public.invitations i SET acceptance_transaction = pg_current_xact_id()
    FROM pending
    WHERE i.user_id = pending.id AND i.token_hash = code_digest
    RETURNING i.user_id::text;
END;

CREATE OR REPLACE FUNCTION claim_invitation(lease_end timestamp, checked_at timestamp)
RETURNS TABLE (expires_at timestamp, token_hash bytea, email text, lease_until timestamp, encrypted_code text)
LANGUAGE sql STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    UPDATE public.invitations i
    SET deliver_at = lease_end
    WHERE i.user_id = (
        SELECT due.user_id FROM public.invitations due
        WHERE due.deliver_at <= checked_at AND due.expires_at > checked_at
        ORDER BY due.deliver_at, due.user_id
        LIMIT 1 FOR UPDATE SKIP LOCKED
    )
    RETURNING i.expires_at, i.token_hash, i.email::text, i.deliver_at, i.encrypted_code;
END;

CREATE OR REPLACE PROCEDURE acknowledge_invitation(code_digest bytea, lease_end timestamp)
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
BEGIN ATOMIC
    UPDATE public.invitations SET encrypted_code = NULL, deliver_at = NULL
    WHERE token_hash = code_digest AND deliver_at = lease_end;
END;

REVOKE EXECUTE ON FUNCTION token_for_digest(bytea), lock_invited_account(bytea, timestamp),
    claim_invitation(timestamp, timestamp) FROM PUBLIC;
REVOKE EXECUTE ON PROCEDURE acknowledge_invitation(bytea, timestamp) FROM PUBLIC;
