WITH invitation AS (
    DELETE FROM staff_invitations
    WHERE token_hash = $1 AND expires_at > $2
    RETURNING user_id, email
)
UPDATE users
SET password = $3, email_verified_at = $2, updated_at = $2
FROM invitation
WHERE users.id = invitation.user_id AND users.email = invitation.email
