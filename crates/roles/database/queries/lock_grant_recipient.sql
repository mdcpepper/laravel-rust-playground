SELECT 1 AS "eligible!"
FROM role_grant_recipients
WHERE id = $1::text
FOR SHARE
