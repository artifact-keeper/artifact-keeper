-- #7641. Operator-submitted graphs are separate from scanner findings and
-- signed SBOMs. Keep just the latest submission per artifact and source.
-- The read joins on both repository and digest so a move or overwrite
-- cannot transfer the evidence to another repository or revision.
-- Down path: DROP TABLE component_path_evidence.
SET LOCAL lock_timeout = '5s';

CREATE TABLE component_path_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    artifact_id UUID NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    checksum_sha256 TEXT NOT NULL CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'),
    source TEXT NOT NULL CHECK (source IN ('declared_cyclonedx', 'observed_cyclonedx', 'npm_lock')),
    submitted_by UUID REFERENCES users(id) ON DELETE SET NULL,
    indexed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    identities TEXT[] NOT NULL,
    graph JSONB NOT NULL,
    UNIQUE (artifact_id, source)
);
CREATE INDEX component_path_evidence_lookup ON component_path_evidence USING gin (identities);
CREATE INDEX component_path_evidence_repo ON component_path_evidence (repository_id);
CREATE INDEX component_path_evidence_actor ON component_path_evidence (submitted_by);
