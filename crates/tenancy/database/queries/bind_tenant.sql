SELECT set_config('app.tenant_id', $1, true) AS "tenant!"
WHERE NULLIF(current_setting('app.tenant_id', true), '') IS NULL
