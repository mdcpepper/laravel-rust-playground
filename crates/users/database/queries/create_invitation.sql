INSERT INTO invitations (user_id, inviter_id, email, token_hash, expires_at, encrypted_code, deliver_at, role_policy)
VALUES ($1::text, $2::text, $3, $4, $5, $6, $7, $8)
