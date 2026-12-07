INSERT INTO user_roles (user_id, role)
SELECT $1::text, unnest($2::text[])
ON CONFLICT (user_id, role) DO NOTHING
