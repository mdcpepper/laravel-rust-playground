INSERT INTO users (id, name, email, password, email_verified_at, created_at, updated_at)
VALUES ($1::text, 'Test User', 'test@example.com', $2, $3, $3, $3)
