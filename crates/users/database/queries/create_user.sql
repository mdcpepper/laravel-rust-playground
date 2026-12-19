INSERT INTO users (id, name, email, password, created_at, updated_at, requires_invitation)
VALUES ($1::text, $2, $3, $4, $5::text::timestamp, $5::text::timestamp, $6)
RETURNING id::text AS "id!", name, email
