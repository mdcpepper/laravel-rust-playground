SELECT id = $2::text AS "recipient!"
FROM users
WHERE id IN ($1::text, $2::text)
ORDER BY id
FOR NO KEY UPDATE
