INSERT INTO users (id, name, email, password, created_at, updated_at)
VALUES ($1::text, $2, $3, $4, $5::text::timestamp, $5::text::timestamp)
RETURNING id::text AS "id!", name, email
