INSERT INTO user_roles (user_id, role)
SELECT $1::text, key
FROM roles
WHERE key = $2
FOR KEY SHARE
