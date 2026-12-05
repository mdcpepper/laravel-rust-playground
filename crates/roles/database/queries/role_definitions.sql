SELECT r.key AS "key: RoleKey", r.name,
       ARRAY(SELECT permission::text FROM role_permissions
             WHERE role = r.key ORDER BY permission COLLATE "C") AS "permissions!"
FROM roles r
WHERE $1::text IS NULL OR r.key = $1
ORDER BY r.key COLLATE "C"
