WITH removed AS (
    DELETE FROM role_grant_rules WHERE source = $1 AND target <> ALL($2::text[])
)
INSERT INTO role_grant_rules (source, target)
SELECT $1, unnest($2::text[])
ON CONFLICT (source, target) DO NOTHING
