SELECT user_id::text AS "recipient!", inviter_id::text AS "inviter!", role_policy AS "policy?: Json<InvitationRoles>"
FROM activating_role_invitations
WHERE token_hash = $1 AND inviter_id IS NOT NULL
