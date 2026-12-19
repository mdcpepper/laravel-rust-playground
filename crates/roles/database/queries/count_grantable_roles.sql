SELECT COUNT(DISTINCT target) AS "total!"
FROM role_grant_paths
WHERE user_id = $1::text
