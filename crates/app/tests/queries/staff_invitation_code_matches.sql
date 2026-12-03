SELECT token_hash = sha256(convert_to($1, 'UTF8'))
FROM staff_invitations
WHERE user_id = $2
