SELECT COALESCE(
    (SELECT true FROM role_grant_paths WHERE user_id = $1::text AND target = $2
     ORDER BY source LIMIT 1 FOR SHARE),
    -- If a visible path disappeared while locking, retry with a fresh snapshot.
    (SELECT false WHERE NOT EXISTS (
        SELECT FROM role_grant_paths WHERE user_id = $1::text AND target = $2
    ))
) AS "granted?"
