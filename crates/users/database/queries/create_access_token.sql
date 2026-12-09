WITH issued AS (
    INSERT INTO personal_access_tokens (id, user_id, digest)
    VALUES ($1::text, $2::text, $3)
    RETURNING id
)
INSERT INTO access_token_scopes (token_id, permission)
SELECT issued.id, scope.permission
FROM issued CROSS JOIN jsonb_array_elements_text($4::jsonb) AS scope(permission)
