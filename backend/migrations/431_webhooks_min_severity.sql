-- #5160: per-webhook minimum severity for proxy-scan notifications.
--
-- A receiver that only wants critical and high findings can now filter the
-- new `proxy_scan_vulnerable` event without changing the repository's blocking
-- threshold. NULL preserves the existing behaviour (every vulnerable verdict
-- is delivered). The five accepted values are the canonical `Severity`
-- vocabulary; validation of operator input happens in the API as well.
--
-- Additive: one nullable text column and a validated CHECK constraint. No
-- backfill and no index. The lock timeout keeps the brief ACCESS EXCLUSIVE lock
-- from queueing behind a long `webhooks` reader.
SET LOCAL lock_timeout = '5s';

ALTER TABLE webhooks
    ADD COLUMN IF NOT EXISTS min_severity TEXT;

ALTER TABLE webhooks
    ADD CONSTRAINT webhooks_min_severity_check
    CHECK (min_severity IS NULL OR min_severity IN ('critical', 'high', 'medium', 'low', 'info'))
    NOT VALID;

ALTER TABLE webhooks
    VALIDATE CONSTRAINT webhooks_min_severity_check;

COMMENT ON COLUMN webhooks.min_severity IS
    'Minimum severity for proxy_scan_vulnerable webhooks; NULL = no filter';
