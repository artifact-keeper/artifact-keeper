-- #5160: per-webhook minimum severity for proxy-scan notifications, plus a
-- per-repo notification log so digest-keyed verdict dedup does not suppress
-- alerts for other repositories that pull the same digest.
--
-- min_severity: a receiver that only wants critical and high findings can
-- filter the new `proxy_scan_vulnerable` event without changing the
-- repository's blocking threshold. NULL preserves the existing behaviour
-- (every vulnerable verdict is delivered). The five accepted values are the
-- canonical `Severity` vocabulary; validation of operator input happens in the
-- API as well.
--
-- proxy_scan_notifications: verdicts are keyed by digest and shared across
-- repositories, but webhook receivers are repo-scoped. Dedup is per
-- (digest, repository) and also fires when max severity escalates on rescan.
--
-- Additive: one nullable text column, a validated CHECK constraint, and one
-- small table. No backfill. The lock timeout keeps the brief ACCESS EXCLUSIVE
-- lock from queueing behind a long `webhooks` reader.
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

CREATE TABLE IF NOT EXISTS proxy_scan_notifications (
    checksum_sha256 TEXT        NOT NULL,
    repository_id   UUID        NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    verdict         TEXT        NOT NULL,
    max_severity    TEXT,
    notified_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (checksum_sha256, repository_id)
);

COMMENT ON TABLE proxy_scan_notifications IS
    'Last proxy_scan.vulnerable notification emitted per (digest, repository); used to dedup repo-scoped alerts (#5160)';
