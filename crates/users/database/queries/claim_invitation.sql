UPDATE invitations
SET deliver_at = $1
WHERE user_id = (
    SELECT user_id
    FROM invitations
    WHERE deliver_at <= $2 AND expires_at > $2
    ORDER BY deliver_at, user_id
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING expires_at, token_hash, email, deliver_at AS "lease_until!", encrypted_code AS "encrypted_code!"
