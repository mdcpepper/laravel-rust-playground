SELECT token.user_id::text AS "owner!",
       to_jsonb(ARRAY(SELECT scope.permission::text
             FROM access_token_scopes AS scope
             WHERE scope.token_id = token.id
             ORDER BY scope.permission)) AS "scopes!"
FROM personal_access_tokens AS token
WHERE token.id = token_for_digest($1)
