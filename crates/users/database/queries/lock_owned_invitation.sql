SELECT users.id::text AS "user_id!", invitations.inviter_id::text, invitations.expires_at, invitations.email,
       invitations.role_policy AS policy
FROM users
JOIN invitations ON invitations.user_id = users.id AND invitations.email = users.email
WHERE users.id = $1::text AND users.is_pending
FOR UPDATE OF users, invitations
