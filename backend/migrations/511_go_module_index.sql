-- Shared public index window. The cursor and its page commit together.
CREATE TABLE go_module_index_window (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    covered_from timestamptz NOT NULL,
    through_at timestamptz NOT NULL CHECK (through_at >= covered_from)
);

CREATE TABLE go_module_index (
    module_path text NOT NULL,
    version text NOT NULL,
    indexed_at timestamptz NOT NULL,
    PRIMARY KEY (module_path, version)
);
CREATE INDEX go_module_index_expiry ON go_module_index (indexed_at);
