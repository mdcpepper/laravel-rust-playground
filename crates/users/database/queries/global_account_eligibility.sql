ALTER TABLE users
    ADD COLUMN requires_invitation boolean NOT NULL DEFAULT false,
    ADD COLUMN is_pending boolean
        GENERATED ALWAYS AS (requires_invitation AND invitation_accepted_at IS NULL) VIRTUAL;
