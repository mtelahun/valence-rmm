-- The Agent Session an install was requested over. An Agent's report of its installs ends the
-- unlisted ones requested over an earlier Session; NULL (before this column) counts as earlier.
ALTER TABLE software_installs ADD COLUMN session_token uuid;
ALTER TABLE update_installs ADD COLUMN session_token uuid;
