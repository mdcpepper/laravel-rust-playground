WITH grants AS MATERIALIZED (
    SELECT DISTINCT ON (rp.permission) rp.permission, ur.role
    FROM user_roles ur
    JOIN role_permissions rp ON rp.role = ur.role
    WHERE ur.user_id = $1::text
    ORDER BY rp.permission, ur.role
), requested AS (
    SELECT permission, role FROM grants WHERE permission IN (SELECT jsonb_array_elements_text($2::jsonb))
), locked AS (
    SELECT FROM requested g
    JOIN user_roles ur ON ur.user_id = $1::text AND ur.role = g.role
    JOIN role_permissions rp ON rp.role = g.role AND rp.permission = g.permission
    WHERE (SELECT count(*) FROM requested) = jsonb_array_length($2::jsonb)
    ORDER BY g.permission
    FOR SHARE OF ur, rp
)
SELECT to_jsonb(ARRAY(SELECT permission::text FROM grants)) AS "permissions!",
       (SELECT count(*) FROM locked) = jsonb_array_length($2::jsonb) AS "locked!"
