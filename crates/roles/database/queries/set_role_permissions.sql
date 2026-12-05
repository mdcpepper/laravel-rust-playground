WITH removed AS (
    DELETE FROM role_permissions WHERE role = $1 AND permission <> ALL($2::text[])
)
INSERT INTO role_permissions (role, permission)
SELECT $1, unnest($2::text[])
ON CONFLICT (role, permission) DO NOTHING
