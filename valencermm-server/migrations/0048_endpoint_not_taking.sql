-- Set when the Server ended a Session because the Agent stopped taking messages; holds the offline Alert open.
ALTER TABLE endpoints ADD COLUMN not_taking boolean NOT NULL DEFAULT false;
