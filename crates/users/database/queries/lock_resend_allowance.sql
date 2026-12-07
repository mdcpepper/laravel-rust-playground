INSERT INTO invitation_resend_limits (email, available_at)
VALUES (normalized_user_email($1), TIMESTAMPTZ 'epoch')
ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
RETURNING ceil(extract(epoch FROM available_at - clock_timestamp()))::bigint AS "retry_after!"
