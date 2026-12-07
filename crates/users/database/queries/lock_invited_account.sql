WITH pending AS (
    SELECT users.id
    FROM users JOIN invitations ON invitations.user_id = users.id
    WHERE invitations.token_hash = $1 AND invitations.expires_at > $2
        AND invitations.inviter_id IS NOT NULL
        AND users.email = invitations.email AND users.invitation_accepted_at IS NULL
    FOR UPDATE OF users, invitations
)
UPDATE invitations SET acceptance_transaction = pg_current_xact_id()
FROM pending
WHERE invitations.user_id = pending.id AND invitations.token_hash = $1
RETURNING invitations.user_id::text AS "id!"
