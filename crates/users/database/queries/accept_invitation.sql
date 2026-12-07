WITH activated AS (
    UPDATE users
    SET password = $3, email_verified_at = $2, invitation_accepted_at = $2, updated_at = $2
    FROM invitations
    WHERE invitations.token_hash = $1
        AND invitations.expires_at > $2
        AND invitations.acceptance_transaction = pg_current_xact_id()
        AND users.id = $4::text
        AND users.id = invitations.user_id
        AND users.email = invitations.email
        AND users.invitation_accepted_at IS NULL
    RETURNING users.id
)
DELETE FROM invitations
USING activated
WHERE invitations.user_id = activated.id AND invitations.token_hash = $1
