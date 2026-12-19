CREATE TABLE invitation_resend_limits (
    email text COLLATE pg_unicode_fast PRIMARY KEY,
    available_at timestamptz NOT NULL
);

ALTER TABLE invitations ADD COLUMN acceptance_transaction xid8;

CREATE VIEW active_users AS
    SELECT id, name, email FROM users
    WHERE NOT EXISTS (
        SELECT 1 FROM invitations
        WHERE invitations.user_id = users.id AND users.invitation_accepted_at IS NULL
    );

CREATE VIEW role_grant_recipients AS SELECT id FROM active_users;

CREATE VIEW activating_role_invitations AS
    SELECT i.token_hash, i.user_id, i.inviter_id, i.role_policy
    FROM invitations i
    WHERE i.acceptance_transaction = pg_current_xact_id_if_assigned();
