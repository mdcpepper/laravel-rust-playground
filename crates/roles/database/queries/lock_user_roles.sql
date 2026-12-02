SELECT role AS "role!: Role"
FROM user_roles
WHERE user_id = $1
ORDER BY role
FOR SHARE
