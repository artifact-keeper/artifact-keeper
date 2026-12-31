-- #4132: nullable for existing mappings and older writers.
-- Finish rolling out the new exchange handler before configuring ceilings.
SET LOCAL lock_timeout = '5s';

ALTER TABLE ci_oidc_identity_mappings ADD COLUMN IF NOT EXISTS scopes TEXT[];
