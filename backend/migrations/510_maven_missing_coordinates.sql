-- no-transaction
-- 510_maven_missing_coordinates.sql
-- #6974: give hosted Maven files stored without their coordinates the
-- `artifact_metadata` row that `maven-metadata.xml` is built from.
--
-- A hosted repository now always builds the group/artifact index from
-- `artifact_metadata` (`format = 'maven'`, `groupId`, `artifactId`) and
-- `artifacts.version`. Every current upload path writes both, but the chunked
-- and generic uploads and the importer of releases before 1.12.0 did not all do
-- so. Until now the `maven-metadata.xml` such a client uploaded was served and
-- hid the gap; without this backfill the versions would drop out of the index.
--
-- The coordinates are the path, `<group>/<artifact>/<version>/<file>`, as
-- `MavenHandler::parse_coordinates` reads it: the file name has to start with
-- `<artifact>-<version>` (`<artifact>-<base version>` under a `-SNAPSHOT`
-- directory). Files that do not, checksum and signature sidecars and
-- `maven-metadata.xml` are left alone, and so is every row that already names
-- its `groupId`. `artifacts.version` is set to the version directory, because
-- the old upload paths recorded another path segment or nothing there.
-- `updated_at` is not touched, so `<lastUpdated>` stays the upload's.
--
-- Paths over 2,000 bytes are skipped: their coordinates could exceed the size
-- limit of an `idx_artifact_metadata_maven_gav` entry and fail the startup.
--
-- A single `DO` block (the file's only statement, so `COMMIT` works inside it)
-- that walks `artifacts` by id in pages of 5000 and commits after each, as
-- migration 492 does. Interrupted, it starts again from the lowest id at the
-- next boot and skips what it has filled in. `lock_timeout` is set per page
-- and a page that cannot get its rows is retried up to five times. The rows
-- to fill in are locked first, so one that another replica deletes meanwhile
-- drops out instead of failing the foreign key. The
-- previous release reads the added rows as it reads those of its own uploads.
--
-- Measured on Postgres 16 with 1,000,000 Maven rows: 8 s when nothing is
-- missing, 87 s when 100,000 rows lack their coordinates.
--
-- Down path: none needed, the rows are correct data.
DO $$
DECLARE
    last_id UUID := '00000000-0000-0000-0000-000000000000';
    next_id UUID;
    attempt integer;
BEGIN
    LOOP
        attempt := 0;
        LOOP
            BEGIN
                SET LOCAL lock_timeout = '5s';
                WITH page AS MATERIALIZED (
                    SELECT id FROM artifacts
                     WHERE id > last_id
                     ORDER BY id
                     LIMIT 5000
                ), split AS MATERIALIZED (
                    SELECT a.id, string_to_array(ltrim(a.path, '/'), '/') AS part
                      FROM page
                      JOIN artifacts a ON a.id = page.id
                      JOIN repositories r
                        ON r.id = a.repository_id
                       AND r.format::text IN ('maven', 'gradle')
                      LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
                     WHERE am.metadata->>'groupId' IS NULL
                       AND octet_length(a.path) <= 2000
                       FOR NO KEY UPDATE OF a
                ), named AS MATERIALIZED (
                    SELECT id,
                           array_to_string(part[1:cardinality(part) - 3], '.') AS group_id,
                           part[cardinality(part) - 2] AS maven_artifact_id,
                           part[cardinality(part) - 1] AS version,
                           part[cardinality(part)] AS file
                      FROM split
                     WHERE cardinality(part) >= 4
                ), prefixed AS MATERIALIZED (
                    SELECT *,
                           regexp_replace(maven_artifact_id,
                               '(_([0-9][^_]*|[^_]*[.][^_]*)){1,2}$', '') AS short_id,
                           regexp_replace(version, '-SNAPSHOT$', '') AS base_version
                      FROM named
                     WHERE maven_artifact_id <> ''
                       AND version <> ''
                       AND char_length(version) <= 255
                       AND lower(file) !~ '[.](md5|sha1|sha256|sha512|asc)$'
                ), rested AS MATERIALIZED (
                    SELECT id, group_id, maven_artifact_id, version,
                           CASE
                               WHEN starts_with(file, maven_artifact_id || '-' || version)
                               THEN substr(file, char_length(maven_artifact_id || '-' || version) + 1)
                               WHEN starts_with(file, maven_artifact_id || '-' || base_version)
                               THEN regexp_replace(
                                   substr(file, char_length(maven_artifact_id || '-' || base_version) + 1),
                                   '^-[0-9]{8}[.][0-9]{6}-[0-9]+', '')
                               WHEN starts_with(file, short_id || '-' || version)
                               THEN substr(file, char_length(short_id || '-' || version) + 1)
                               WHEN starts_with(file, short_id || '-' || base_version)
                               THEN regexp_replace(
                                   substr(file, char_length(short_id || '-' || base_version) + 1),
                                   '^-[0-9]{8}[.][0-9]{6}-[0-9]+', '')
                           END AS rest
                      FROM prefixed
                ), gap AS MATERIALIZED (
                    SELECT id, group_id, maven_artifact_id, version,
                           substring(rest FROM '^-(.+)[.][^.]+$') AS classifier,
                           CASE WHEN starts_with(rest, '.') THEN substr(rest, 2)
                                ELSE substring(rest FROM '[^.]+$') END AS extension
                      FROM rested
                     WHERE rest ~ '^([.].+|-.+[.][^.]+)$'
                ), versioned AS (
                    UPDATE artifacts a
                       SET version = gap.version
                      FROM gap
                     WHERE a.id = gap.id
                       AND a.version IS DISTINCT FROM gap.version
                ), filled AS (
                    INSERT INTO artifact_metadata (artifact_id, format, metadata)
                    SELECT id, 'maven',
                           jsonb_strip_nulls(jsonb_build_object(
                               'groupId', group_id,
                               'artifactId', maven_artifact_id,
                               'version', version,
                               'classifier', classifier,
                               'extension', extension))
                      FROM gap
                    ON CONFLICT (artifact_id) DO UPDATE
                       SET format = EXCLUDED.format,
                           metadata = CASE
                               WHEN jsonb_typeof(artifact_metadata.metadata) = 'object'
                               THEN artifact_metadata.metadata || EXCLUDED.metadata
                               ELSE EXCLUDED.metadata END
                )
                SELECT id INTO next_id FROM page ORDER BY id DESC LIMIT 1;
                EXIT;
            EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
                attempt := attempt + 1;
                IF attempt >= 5 THEN
                    RAISE;
                END IF;
                PERFORM pg_sleep(attempt);
            END;
        END LOOP;
        EXIT WHEN next_id IS NULL;
        last_id := next_id;
        COMMIT;
    END LOOP;
END
$$;
