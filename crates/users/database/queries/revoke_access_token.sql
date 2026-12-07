DELETE FROM personal_access_tokens
WHERE id = $1::text AND user_id = $2::text
