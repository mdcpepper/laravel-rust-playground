SELECT users.id::text AS "id!"
FROM users
JOIN invitations ON invitations.user_id = users.id
WHERE invitations.token_hash = $1
FOR UPDATE OF users, invitations
