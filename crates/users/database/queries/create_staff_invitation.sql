INSERT INTO staff_invitations (user_id, email, token_hash, expires_at, encrypted_code, deliver_at)
VALUES ($1::text, $2, $3, $4, $5, $6)
