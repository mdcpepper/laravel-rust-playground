SELECT id::text AS "id!", name AS "name!", email AS "email!"
FROM active_users
ORDER BY id ASC
LIMIT $1 OFFSET $2
