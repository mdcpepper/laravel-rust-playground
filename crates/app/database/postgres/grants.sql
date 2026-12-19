-- Run as the schema object owner after migrating.
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions, cache, cache_locks TO laravel_app;

GRANT EXECUTE ON PROCEDURE login_credentials(text), session_credentials(text) TO laravel_app;
GRANT SELECT (id, name, email, is_pending),
      INSERT (id, name, email, password, created_at, updated_at, requires_invitation),
      UPDATE (password, remember_token, updated_at, invitation_accepted_at, email_verified_at),
      DELETE ON users TO laravel_app;
GRANT SELECT ON active_users, role_grant_recipients, role_grant_paths, active_role_grant_rules TO laravel_app;
GRANT SELECT, INSERT, UPDATE (name) ON roles TO laravel_app;
GRANT SELECT, INSERT, DELETE ON role_permissions, role_grant_rules, user_roles TO laravel_app;

-- SELECT FOR SHARE requires UPDATE on at least one column of each locked relation.
GRANT UPDATE (role) ON user_roles, role_permissions TO laravel_app;
GRANT UPDATE (target) ON role_grant_rules TO laravel_app;
GRANT UPDATE (eligible) ON role_grant_recipients TO laravel_app;

GRANT SELECT (id, user_id), INSERT, DELETE ON personal_access_tokens TO laravel_app;
GRANT INSERT, SELECT ON access_token_scopes TO laravel_app;
GRANT EXECUTE ON FUNCTION token_for_digest(bytea), lock_invited_account(bytea, timestamp) TO laravel_app;
GRANT SELECT ON activating_role_invitations TO laravel_app;
GRANT SELECT (user_id, inviter_id, email, expires_at, role_policy, acceptance_transaction),
      INSERT (user_id, inviter_id, email, token_hash, expires_at, encrypted_code, deliver_at, role_policy),
      UPDATE (token_hash, encrypted_code, deliver_at), DELETE ON invitations TO laravel_app;
GRANT SELECT, INSERT, UPDATE ON invitation_resend_limits TO laravel_app;

GRANT EXECUTE ON FUNCTION claim_invitation(timestamp, timestamp) TO laravel_worker;
GRANT EXECUTE ON PROCEDURE acknowledge_invitation(bytea, timestamp) TO laravel_worker;
GRANT SELECT, UPDATE (available_at), DELETE ON invitation_resend_limits TO laravel_worker;

GRANT EXECUTE ON PROCEDURE discover_tenancies(text, bigint, bigint) TO laravel_app;

GRANT EXECUTE ON PROCEDURE provision_tenant(text, text, text, text, timestamp) TO laravel_operator;
