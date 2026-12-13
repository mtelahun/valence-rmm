-- The requested ids a winget Hold kept out of the request; the Agent never saw them.
ALTER TABLE software_installs ADD COLUMN held_ids text[] NOT NULL DEFAULT '{}';
