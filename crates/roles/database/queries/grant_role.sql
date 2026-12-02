WITH manager AS (
    SELECT user_id FROM user_roles WHERE user_id = $1 AND role = 'manager' FOR SHARE
), granted AS (
    INSERT INTO user_roles (user_id, role)
    SELECT $2, $3 FROM manager
    ON CONFLICT (user_id, role) DO NOTHING
    RETURNING user_id
)
SELECT EXISTS (SELECT 1 FROM granted) AS "created!"
FROM manager
