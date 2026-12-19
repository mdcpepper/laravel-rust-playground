DELETE FROM users
USING invitations
WHERE users.id = $1::text
    AND users.is_pending
    AND invitations.user_id = users.id
    AND invitations.email = users.email
