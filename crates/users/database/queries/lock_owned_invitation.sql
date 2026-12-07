SELECT invitations.inviter_id::text, invitations.expires_at, invitations.email,
       invitations.role_policy AS "policy: Json<InvitationRoles>"
FROM users
JOIN invitations ON invitations.user_id = users.id AND invitations.email = users.email
WHERE users.id = $1::text AND users.invitation_accepted_at IS NULL
FOR UPDATE OF users, invitations
