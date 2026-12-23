-- 489_promotion_approvals_checksum.sql
-- GHSA-3637-345m-6f46: a promotion approval authorizes the bytes it was
-- requested for, not the artifact id.
--
-- A row keeps its id when its bytes are overwritten (a re-upload to the same
-- path, including delete then re-upload). An approval recorded only the
-- artifact id, so bytes written after the request were promoted under it:
-- approving the request, or consuming the approval through /promote, copied
-- whatever the row held at that moment, bytes no reviewer saw.
--
-- `artifact_checksum_sha256` records the bytes the request was filed for.
-- Approving it (`approval::approve_promotion`) and consuming it
-- (`approval::try_consume_approval`) both require the source row to hold
-- exactly those bytes.
--
-- Why a trigger stamps it: the request handler writes the checksum it read,
-- and the trigger fills it for any insert that does not, from the artifact's
-- bytes at insert time, so no insert path leaves a new approval unbound.
--
-- Approvals that exist when this migration runs are NOT backfilled: nothing
-- records which bytes their reviewer saw, and stamping today's bytes would
-- bless any overwrite that already happened. They keep a NULL checksum, which
-- matches no bytes: a pending one cannot be approved and an approved,
-- unconsumed one cannot be consumed, and each must be requested again.
-- Cost: ADD COLUMN with no default is catalogue-only; no rows are rewritten.
-- Down path: drop the trigger, the function and the column.
SET LOCAL lock_timeout = '5s';

ALTER TABLE promotion_approvals ADD COLUMN IF NOT EXISTS artifact_checksum_sha256 CHAR(64);

COMMENT ON COLUMN promotion_approvals.artifact_checksum_sha256 IS
    'The artifacts.checksum_sha256 the request was filed for. The request can be approved, '
    'and the approval consumed, only while the artifact still holds these bytes. NULL for '
    'requests filed before it was recorded; those match no bytes (GHSA-3637-345m-6f46).';

CREATE OR REPLACE FUNCTION ak_promotion_approvals_checksum_stamp()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    SELECT a.checksum_sha256 INTO NEW.artifact_checksum_sha256
      FROM artifacts a
     WHERE a.id = NEW.artifact_id;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS promotion_approvals_checksum_stamp ON promotion_approvals;
CREATE TRIGGER promotion_approvals_checksum_stamp
    BEFORE INSERT ON promotion_approvals
    FOR EACH ROW
    WHEN (NEW.artifact_checksum_sha256 IS NULL)
    EXECUTE FUNCTION ak_promotion_approvals_checksum_stamp();
