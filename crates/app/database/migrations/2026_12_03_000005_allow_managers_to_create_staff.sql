INSERT INTO role_permissions (role, permission)
VALUES ('manager', 'staff.create')
ON CONFLICT (role, permission) DO NOTHING
