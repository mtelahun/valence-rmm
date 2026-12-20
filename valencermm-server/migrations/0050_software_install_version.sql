-- The pinned version of a Software install; null for an unpinned install.
ALTER TABLE software_installs ADD COLUMN version text;
