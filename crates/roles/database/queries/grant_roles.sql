INSERT INTO user_roles (user_id, role)
SELECT $1::text, jsonb_array_elements_text($2::jsonb)
ON CONFLICT (user_id, role) DO NOTHING
