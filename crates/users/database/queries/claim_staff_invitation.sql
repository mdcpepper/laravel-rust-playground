UPDATE staff_invitations
SET deliver_at = $1
WHERE user_id = (
    SELECT user_id
    FROM staff_invitations
    WHERE deliver_at <= $2 AND expires_at > $2
    ORDER BY deliver_at, user_id
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING token_hash, email, encrypted_code AS "encrypted_code!"
