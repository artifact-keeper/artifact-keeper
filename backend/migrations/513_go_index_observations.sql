-- Retain exact public mirror timestamps for observed versions after the
-- rolling feed window advances. Keep the local first_seen clock independent.
ALTER TABLE age_gate_version_observations ADD COLUMN go_indexed_at timestamptz;
