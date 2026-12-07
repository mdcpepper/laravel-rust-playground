WITH chosen AS MATERIALIZED (
    SELECT DISTINCT ON (target) target, source
    FROM role_grant_paths
    WHERE user_id = $1::text AND target = ANY($2::text[])
    ORDER BY target, source
), locked AS (
    SELECT FROM chosen
    JOIN role_grant_paths path USING (target, source)
    WHERE path.user_id = $1::text
    ORDER BY chosen.target
    FOR SHARE OF path
)
SELECT CASE
    WHEN EXISTS (SELECT unnest($2::text[]) EXCEPT SELECT target FROM chosen) THEN false
    WHEN (SELECT count(*) FROM locked) = (SELECT count(*) FROM chosen) THEN true
    -- A chosen path disappeared during the lock wait. Retry with a fresh snapshot.
END AS "granted?"
