SELECT
    users.id::text AS "id!",
    users.password,
    users.remember_token
FROM users
JOIN active_users USING (id)
WHERE users.id = $1::text
