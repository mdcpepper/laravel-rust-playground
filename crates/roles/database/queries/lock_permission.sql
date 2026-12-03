SELECT 1 AS "granted!"
FROM user_roles ur
JOIN role_permissions rp ON rp.role = ur.role
WHERE ur.user_id = $1::text AND rp.permission = $2
ORDER BY ur.role
LIMIT 1
FOR SHARE OF ur, rp
