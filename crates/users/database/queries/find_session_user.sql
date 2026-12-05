SELECT
    users.id::text AS "id!",
    users.name,
    users.email,
    users.email_verified_at,
    users.invitation_accepted_at,
    users.password AS "password: PasswordHash",
    users.remember_token AS "remember_token: RememberToken",
    users.created_at AS "created_at!",
    users.updated_at AS "updated_at!"
FROM users
JOIN active_users USING (id)
WHERE users.id = $1::text
