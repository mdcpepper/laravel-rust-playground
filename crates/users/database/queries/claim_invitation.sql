SELECT expires_at AS "expires_at!", token_hash AS "token_hash!", email AS "email!",
       lease_until AS "lease_until!", encrypted_code AS "encrypted_code!"
FROM claim_invitation($1::timestamp, $2::timestamp)
