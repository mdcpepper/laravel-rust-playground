WITH RECURSIVE candidates(key) AS (
    SELECT key FROM roles WHERE key IN (SELECT jsonb_array_elements_text($1::jsonb))
    UNION
    SELECT rule.target FROM candidates
    JOIN active_role_grant_rules rule ON rule.source = candidates.key
)
SELECT key AS "key!",
       to_jsonb(ARRAY(SELECT permission::text FROM role_permissions WHERE role = candidates.key)) AS "permissions!",
       to_jsonb(ARRAY(SELECT target::text FROM role_grant_rules WHERE source = candidates.key)) AS "targets!"
FROM candidates
