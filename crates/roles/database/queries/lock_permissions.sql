WITH grants AS MATERIALIZED (
    SELECT DISTINCT ON (rp.permission) rp.permission, ur.role
    FROM user_roles ur
    JOIN role_permissions rp ON rp.role = ur.role
    WHERE ur.user_id = $1::text
    ORDER BY rp.permission, ur.role
), requested AS (
    SELECT permission, role FROM grants WHERE permission = ANY($2::text[])
), locked AS (
    SELECT FROM requested g
    JOIN user_roles ur ON ur.user_id = $1::text AND ur.role = g.role
    JOIN role_permissions rp ON rp.role = g.role AND rp.permission = g.permission
    WHERE (SELECT count(*) FROM requested) = cardinality($2)
    ORDER BY g.permission
    FOR SHARE OF ur, rp
)
SELECT ARRAY(SELECT permission::text FROM grants) AS "permissions!",
       (SELECT count(*) FROM locked) = cardinality($2) AS "locked!"
