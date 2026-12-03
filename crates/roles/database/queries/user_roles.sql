SELECT role AS "role!: Role"
FROM user_roles
WHERE user_id = $1 AND role IN ('staff', 'manager')
