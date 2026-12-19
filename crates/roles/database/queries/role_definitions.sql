SELECT r.key, r.name,
       to_jsonb(ARRAY(SELECT permission::text FROM role_permissions
             WHERE role = r.key ORDER BY permission COLLATE "C")) AS "permissions!",
       to_jsonb(ARRAY(SELECT target::text FROM role_grant_rules
             WHERE source = r.key ORDER BY target COLLATE "C")) AS "grantable_roles!"
FROM roles r
WHERE $1::text IS NULL OR r.key = $1
ORDER BY r.key COLLATE "C"
LIMIT $2 OFFSET $3
