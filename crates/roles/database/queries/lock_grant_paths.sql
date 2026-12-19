WITH candidates AS MATERIALIZED (
    SELECT DISTINCT ON (target) target, source
    FROM role_grant_paths
    WHERE user_id = $1::text AND target IN (SELECT jsonb_array_elements_text($2::jsonb))
    ORDER BY target, source
), chosen AS (
    -- Avoid waiting on unrelated locks for an already unsupported batch.
    SELECT * FROM candidates
    WHERE NOT EXISTS (SELECT jsonb_array_elements_text($2::jsonb) EXCEPT SELECT target FROM candidates)
), locked AS (
    SELECT ur.role AS assigned, rp.role AS grantor, rule.source, rule.target
    FROM chosen
    JOIN user_roles ur ON ur.user_id = $1::text AND ur.role = chosen.source
    JOIN role_permissions rp ON rp.role = chosen.source AND rp.permission = $3
    JOIN role_grant_rules rule ON rule.source = chosen.source AND rule.target = chosen.target
    ORDER BY chosen.target
    FOR SHARE OF ur, rp, rule
)
SELECT to_jsonb(ARRAY(SELECT assigned FROM locked)) AS "assigned!",
       to_jsonb(ARRAY(SELECT grantor FROM locked)) AS "grantors!",
       to_jsonb(ARRAY(SELECT ARRAY[source, target] FROM locked)) AS "rules!",
       (SELECT count(*) FROM locked) <> (SELECT count(*) FROM chosen) AS "missed!"
