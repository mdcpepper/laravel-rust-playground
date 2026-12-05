UPDATE users
SET remember_token = $2
WHERE id = $1::text
