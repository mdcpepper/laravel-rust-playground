SELECT
    users.id::text AS "id!",
    users.password,
    users.remember_token
FROM users
JOIN active_users USING (id)
WHERE normalized_user_email(users.email) COLLATE pg_unicode_fast = normalized_user_email($1)
