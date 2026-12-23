-- 491_saml_consumed_assertions.sql
-- SAML assertions that have been accepted, so the same assertion is never
-- accepted twice. The key is the IdP entity id and the assertion ID. A row is
-- kept until the assertion expires (the earlier of its SubjectConfirmationData
-- and Conditions NotOnOrAfter, at most 24 hours). The table is in the
-- database so every replica sees it. Expired rows are removed on each SAML
-- sign-in (a bounded batch) and by the SSO session cleanup job. Backups do not
-- export it: it is short-lived cache data, not in the export allowlist.
--
-- Expand only: a new, empty table. Down path: drop the table.
CREATE TABLE IF NOT EXISTS saml_consumed_assertions (
    issuer TEXT NOT NULL,
    assertion_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (issuer, assertion_id)
);

CREATE INDEX IF NOT EXISTS idx_saml_consumed_assertions_expires_at
    ON saml_consumed_assertions (expires_at);
