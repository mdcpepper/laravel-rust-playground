DELETE FROM invitation_resend_limits WHERE email IN (
    SELECT email FROM invitation_resend_limits WHERE available_at <= statement_timestamp()
    FOR UPDATE SKIP LOCKED
)
