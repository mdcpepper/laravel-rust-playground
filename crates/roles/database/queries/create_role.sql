INSERT INTO roles (key, name) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING
