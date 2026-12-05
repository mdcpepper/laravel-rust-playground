SELECT inviter_id::text
FROM invitations
WHERE token_hash = $1 AND expires_at > $2
