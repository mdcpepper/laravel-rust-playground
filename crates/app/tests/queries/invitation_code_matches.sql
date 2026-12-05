SELECT token_hash = sha256(convert_to($1, 'UTF8'))
    AND encrypted_code IS NULL
    AND deliver_at IS NULL
FROM invitations
WHERE user_id = $2
