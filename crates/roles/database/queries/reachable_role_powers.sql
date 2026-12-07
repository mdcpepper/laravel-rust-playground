WITH RECURSIVE reachable(key) AS (
    SELECT key FROM roles WHERE key = ANY($1::text[])
    UNION
    SELECT rule.target FROM reachable
    JOIN active_role_grant_rules rule ON rule.source = reachable.key
)
SELECT key AS "key!: RoleKey",
       ARRAY(SELECT permission::text FROM role_permissions WHERE role = reachable.key) AS "permissions!",
       ARRAY(SELECT target::text FROM active_role_grant_rules WHERE source = reachable.key) AS "targets!: Vec<RoleKey>"
FROM reachable
