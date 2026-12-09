WITH RECURSIVE reachable(key) AS (
    SELECT key FROM roles WHERE key IN (SELECT jsonb_array_elements_text($1::jsonb))
    UNION
    SELECT rule.target FROM reachable
    JOIN active_role_grant_rules rule ON rule.source = reachable.key
)
SELECT key AS "key!",
       to_jsonb(ARRAY(SELECT permission::text FROM role_permissions WHERE role = reachable.key)) AS "permissions!",
       to_jsonb(ARRAY(SELECT target::text FROM active_role_grant_rules WHERE source = reachable.key)) AS "targets!"
FROM reachable
