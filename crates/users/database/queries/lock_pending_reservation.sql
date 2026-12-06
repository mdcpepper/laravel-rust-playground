SELECT users.id::text AS "id!", invitations.expires_at
FROM users
JOIN invitations ON invitations.user_id = users.id AND invitations.email = users.email
WHERE users.invitation_accepted_at IS NULL
    AND normalized_user_email(users.email) COLLATE pg_unicode_fast = normalized_user_email($1)
FOR UPDATE OF users, invitations
