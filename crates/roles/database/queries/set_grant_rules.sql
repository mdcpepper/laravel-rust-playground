WITH removed AS (
    DELETE FROM role_grant_rules WHERE source = $1 AND target NOT IN (SELECT jsonb_array_elements_text($2::jsonb))
)
INSERT INTO role_grant_rules (source, target)
SELECT $1, jsonb_array_elements_text($2::jsonb)
ON CONFLICT (source, target) DO NOTHING
