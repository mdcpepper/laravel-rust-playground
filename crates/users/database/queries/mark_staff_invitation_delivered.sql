UPDATE staff_invitations
SET encrypted_code = NULL, deliver_at = NULL
WHERE token_hash = $1
