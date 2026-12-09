WITH removed AS (
    DELETE FROM role_permissions WHERE role = $1 AND permission NOT IN (SELECT jsonb_array_elements_text($2::jsonb))
)
INSERT INTO role_permissions (role, permission)
SELECT $1, jsonb_array_elements_text($2::jsonb)
ON CONFLICT (role, permission) DO NOTHING
