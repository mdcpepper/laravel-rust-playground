INSERT INTO permissions (key)
VALUES ('staff.create')
ON CONFLICT (key) DO NOTHING
