CREATE OR REPLACE FUNCTION normalized_user_email(address text) RETURNS text
LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE
RETURN casefold(regexp_replace(address COLLATE pg_unicode_fast, '^[[:space:]]+|[[:space:]]+$', '', 'g'));

CREATE UNIQUE INDEX users_normalized_email_unique ON users
    (normalized_user_email(email) COLLATE pg_unicode_fast);
