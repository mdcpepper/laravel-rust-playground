DELETE FROM users
USING invitations
WHERE users.id = $1::text
    AND users.invitation_accepted_at IS NULL
    AND invitations.user_id = users.id
    AND invitations.email = users.email
