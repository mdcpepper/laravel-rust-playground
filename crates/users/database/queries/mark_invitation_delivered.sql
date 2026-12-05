UPDATE invitations
SET encrypted_code = NULL, deliver_at = NULL
WHERE token_hash = $1 AND deliver_at = $2
