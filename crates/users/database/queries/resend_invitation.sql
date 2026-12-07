WITH rotated AS (
    UPDATE invitations SET token_hash = $2, encrypted_code = $3, deliver_at = $4
    WHERE user_id = $1::text
    RETURNING email
)
UPDATE invitation_resend_limits SET available_at = clock_timestamp() + INTERVAL '1 minute'
FROM rotated WHERE invitation_resend_limits.email = normalized_user_email(rotated.email)
